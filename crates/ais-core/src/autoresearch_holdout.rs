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
    IntraFunctionBodyPadding,
    YamlFlowBlockStyleToggle,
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
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);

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
    cases.extend(holdout_cases_batch_25(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_26(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_27(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_28(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_29(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_30(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_31(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_32(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_33(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_34(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_35(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_36(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_37(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_38(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_39(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_40(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_41(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_42(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_43(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_44(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_45(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_46(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_47(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_48(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_49(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_50(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_51(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_52(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_53(&core_pallets, &srv_pallets));
    cases.extend(holdout_cases_batch_54(&core_pallets));
    cases.extend(holdout_cases_batch_55(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_56(
        &core_pallets,
        &srv_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_57(
        &core_pallets,
        &srv_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_58(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_59(&core_pallets));
    cases.extend(holdout_cases_batch_60(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_61(&srv_pallets));
    cases.extend(holdout_cases_batch_62(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_63(&ag_pallets, &srv_pallets));
    cases.extend(holdout_cases_batch_64(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_65(&ag_pallets, &srv_pallets));
    cases.extend(holdout_cases_batch_66(
        &core_pallets,
        &ag_pallets,
        &srv_pallets,
    ));
    cases.extend(holdout_cases_batch_67(&core_pallets, &ag_pallets));
    cases.extend(holdout_cases_batch_68(
        &core_pallets,
        &ag_pallets,
        &srv_pallets,
    ));
    cases.extend(holdout_cases_batch_69(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_70(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_71(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_72(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_73(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_74(&core_pallets, &srv_pallets));
    cases.extend(holdout_cases_batch_75(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_76(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_77(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_78(&core_pallets));
    cases.extend(holdout_cases_batch_79(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_80(&core_pallets));
    cases.extend(holdout_cases_batch_81(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_82(&srv_pallets));
    cases.extend(holdout_cases_batch_83(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_84(&srv_pallets));
    cases.extend(holdout_cases_batch_85(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_86(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_87(&srv_pallets, &ag_pallets));
    cases.extend(holdout_cases_batch_88(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_89(&srv_pallets, &ag_pallets));
    cases.extend(holdout_cases_batch_90(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_91(&srv_pallets));
    cases.extend(holdout_cases_batch_92(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_93(&srv_pallets));
    cases.extend(holdout_cases_batch_94(&res_pallets, &fc_pallets));
    cases.extend(holdout_cases_batch_95(&srv_pallets, &ag_pallets));
    cases.extend(holdout_cases_batch_96(&srv_pallets, &ag_pallets));
    cases.extend(holdout_cases_batch_97(&srv_pallets, &ag_pallets));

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
            "HOLD-R379-FC-MERKLE-ODD-LEAF-DUP" => "RFC6962-MERKLE-DOMAIN-SEP-NO-DUP-R379-FC-002",
            "HOLD-R379-FC-PROVIDER-TURSO-PLATFORM-FALLBACK" => {
                "PROVIDER-TURSO-BYOK-RUNTIME-FAIL-CLOSED-R379-FC-001"
            }
            "HOLD-R379-FC-SFLOAT-UNCHECKED-NAN-2047" => {
                "IEEE11073-SFLOAT-NAN-SENTINEL-GUARD-R379-FC-003"
            }
            "HOLD-R379-FC-CDC-CURSORLESS-CHUNK-RESEND" => {
                "MULTI-CURSOR-CDC-NO-UNBOUNDED-RESEND-R379-FC-005"
            }
            "HOLD-R380-FC-SYNC-SPAWN-8MB-VEC" => "PREHASHED-32B-SYNC-INTEGRITY-QUEUE-R380-FC-001",
            "HOLD-R380-FC-TURSO-OPTIONAL-URL-BYPASS" => {
                "TURSO-BYOK-STRICT-ORG-SLUG-VALIDATION-R380-FC-002"
            }
            "HOLD-R380-FC-ANDROID-NO-CANONICAL-VIEW" => {
                "ANDROID-VAULT-FK-PROVENANCE-AND-CANONICAL-VIEW-R380-FC-003"
            }
            "HOLD-R381-FC-CLOUDBUILD-NO-SQLD-JWT" => {
                "CLOUDBUILD-SQLD-JWT-AND-STATELESS-CRED-VAULT-KEY-R381-FC-001"
            }
            "HOLD-R381-FC-HRANA-SUBERROR-SWALLOW" => {
                "HRANA-SUBERROR-FAIL-CLOSED-AND-RESULTS0-BIJECTION-R381-FC-002"
            }
            "HOLD-R381-FC-IOS-ROWID-ONLY-TOMBSTONE" => {
                "CDC-TOMBSTONE-CURSOR-AND-ANDROID-CANONICAL-DEDUP-R381-FC-003"
            }
            "HOLD-R381-FC-CSRF-RWLOCK-SORT-CLIFF" => {
                "CSRF-SHARDED-LRU-INTEGRITY-GROUP-COMMIT-AND-SHARED-TLS-R381-FC-005"
            }
            "HOLD-R382-FC-AUDIT-GLOBAL-RWLOCK" => {
                "AUDIT-LOGGER-SHARDED-LRU-ZERO-PUBLIC-CLONE-AND-ISO7812-TABLE-R382-FC-001"
            }
            "HOLD-W158-CONVERGE-NO-DETACHED-HEAL" => {
                "AUTOCODE-DETACHED-CONVERGE-WORKTREE-AND-NO-EMPTY-EXPORT-W158-001"
            }
            "HOLD-W158-DAEMON-WRONG-SLICE" => {
                "AUTOCODE-LOCAL-REF-DEDUP-CRATE-DIVERSITY-AND-15M-SUPERVISOR-W158-003"
            }
            "HOLD-R383-FC-RETIRED-GEMINI" => "AI-NO-RETIRED-GEMINI-MODELS-GLOBAL-R383-001",
            "HOLD-R383-FC-GEMINI-MISSING-SIG" | "HOLD-R383-FC-GEMINI-RAW-BODY-LOG" => {
                "AI-GEMINI-THOUGHT-SIGNATURE-AND-ZERO-RAW-BODY-LOG-R383-003"
            }
            "HOLD-R383-FC-SECURITY-EVENTS-SORT" => {
                "PERF-SHARDED-SECURITY-EVENTS-AND-UNIFIED-ACCESS-SHARDS-R383-005"
            }
            "HOLD-W159-FRONTIER-NO-CANARY" => {
                "AI-PLAN-CARBON-HIGH-ACT-HELIUM-AND-FRONTIER-CANARY-W159-002"
            }
            "HOLD-W159-NO-FLEET-WATCHDOG" => {
                "AGT-UNIVERSAL-FLEET-SUPERVISOR-AND-COMPILE-LOCK-SCOPE-W159-004"
            }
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
            "HOLD-V62-PRIVILEGED-SHELL-INTERP" => "SRV-NO-SHELL-INTERP-PRIVILEGED-OPS-001",
            "HOLD-V62-DEK-STDIN-UNCHECKED" => "DEK-AND-VAULT-ACL-STDIN-CHECKED-001",
            "HOLD-V62-DR-CHAOS-NO-RAM-MOUNT" => "DR-CHAOS-SANDBOX-RAM-MOUNT-AND-RAII-001",
            "HOLD-V62-K8S-OCI-VOL-UNMOUNTED" => "K8S-OCI-IMAGE-VOLUME-MOUNT-TOTALITY-001",
            "HOLD-V62-SYSTEMD-TIMER-UNHARDENED" => "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
            "HOLD-V62-SHEDDER-BLOCKING-TOKIO" => "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
            "HOLD-V63-USER-ROOT-SECCOMP-DROP" => "SYSTEMD-NO-EXPLICIT-USER-ROOT-WITH-SECCOMP-001",
            "HOLD-V63-PROM-ONESHOT-ALIASING" => "PROM-ONESHOT-FAILED-NYQUIST-WINDOW-001",
            "HOLD-V63-TLS-SCLIENT-NO-HOSTNAME" => "TLS-VERIFY-HOSTNAME-AND-NO-SHELL-PIPE-001",
            "HOLD-V63-CURL-STDIN-SECRET" => "VERIFY-STDIN-CHECKED-FAIL-CLOSED-001",
            "HOLD-V63-SH-OUT-WRAPPER" => "SRV-ZERO-SH-OUT-WRAPPER-001",
            "HOLD-V64-AI-GW-NO-ENTITY-CT" => "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
            "HOLD-V64-DOC-DRAFT-DISTRIBUTE" | "HOLD-V64-TS-DOC-TEAM-KEYS" => {
                "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001"
            }
            "HOLD-V64-LEASE-IDLE-KEEPALIVE" | "HOLD-V64-ORPHAN-TOOL-COMPACT" => {
                "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001"
            }
            "HOLD-V64-TWENTY-AFTER-PAGINATE" | "HOLD-V64-BANDIT-NOW-UNIX-KEY" => {
                "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001"
            }
            "HOLD-V64-PROM-UNSCOPED-NS" => "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
            "HOLD-V64-SABLIER-THERMAL-COUPLE" => "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
            "HOLD-V65-SOCKET-WRITE-UNBOUNDED" => "TCP-HTTP-SERVER-WRITE-DEADLINE-AND-LOCK-001",
            "HOLD-V65-DO-POISON-PILL-REPLAY" => "EDGE-DO-WEBHOOK-REPLAY-TIMEOUT-AND-ATOB-GUARD-001",
            "HOLD-V65-MSR-THREAD-SUM" => "HW-PACKAGE-THROTTLE-NO-THREAD-SUM-001",
            "HOLD-V65-SLA-UNWEIGHTED-OFFSET" => "SLA-EXPECTED-DOWNTIME-PROB-WEIGHTED-001",
            "HOLD-V66-K8S-NONCANONICAL-SLUG" => "K8S-CANONICAL-ENTITY-LABEL-001",
            "HOLD-V66-APOLLO-NONAME-HANDOFF" => "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
            "HOLD-V66-TWENTY-UNIT-MISMATCH" | "HOLD-V66-TWENTY-NO-INDEX-DEDUP" => {
                "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001"
            }
            "HOLD-V66-LLAMA-UNPINNED-BG" | "HOLD-V66-CAPSULE-PREPEND" => {
                "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001"
            }
            "HOLD-V66-AI-ROUTER-WEBHOOK-CAP" => "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
            "HOLD-V66-MAIL-SPACE-COLON-FAKE-RE" => "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
            "HOLD-V67-CLI-TRY-JOIN-SWALLOW" => "CLI-UNKNOWN-SUBCOMMAND-AND-TRY-JOIN-FLATTEN-001",
            "HOLD-V67-DR-UNIX-PG-ISREADY" => "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
            "HOLD-V67-PROMOTER-RAW-SECRET" => "SECRET-CONFIG-ZEROIZING-MEMORY-001",
            "HOLD-V67-DO-ALARM-NO-DLQ-PRUNE" => "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
            "HOLD-V68-PLAID-PLAINTEXT-SYNC" => "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
            "HOLD-V68-MCP-ORIGIN-PREFIX" => "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
            "HOLD-V68-CRM-GCP-RAW-PROJECT"
            | "HOLD-V68-CRM-HOGQL-UNVALIDATED"
            | "HOLD-V68-CRM-FETCH-UNBOUNDED" => "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            "HOLD-V68-WEB-UNPOOLED-USERDB" => "WEB-USER-DB-SHARED-POOL-001",
            "HOLD-V69-BURST-NO-MODEL" => "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
            "HOLD-V69-GOV-P0-SAVEPOINT" => "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
            "HOLD-V69-XYZ-IN-COM-CRM" => "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
            "HOLD-V70-SABLIER-HEAVY-SAT" => "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
            "HOLD-V70-TRAEFIK-SSE-BUF" => "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
            "HOLD-V70-WORKER-SSE-DEADLINE" => "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
            "HOLD-V70-GATEWAY-LIVE-SSE" => "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
            "HOLD-V71-DEAD-LEGACY-POOL" => "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
            "HOLD-V71-ROUTE-SHARED-DB" => "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            "HOLD-V71-OPFS-SYNC-PLAID" => "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
            "HOLD-V71-MCP-SSRF-AND-CORS" => "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
            "HOLD-V71-CRM-HTTP-SAFETY" => "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
            "HOLD-V72-KV-STRIDE-COMPACT" => "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
            "HOLD-V72-BURST-P0-PREEMPT" => "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
            "HOLD-V72-PROM-EMPTY-CONT" => "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
            "HOLD-V72-CASCADE-LOCK" => "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
            "HOLD-V73-TWENTY-GQL-LAYOUT" => "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
            "HOLD-V73-EPHEMERAL-CTX" => "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
            "HOLD-V73-DASH-AGG-SIM" => "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
            "HOLD-V74-PASSIVE-CTX" => "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
            "HOLD-V74-P0-FALLBACK" => "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
            "HOLD-V74-BG-DETERMINISTIC" => "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
            "HOLD-V74-KEPLER-TJMAX" => "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
            "HOLD-V76-SRV-NEUTRALITY" => "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001",
            "HOLD-V76-TEAM-ROUTING" => "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
            "HOLD-V76-DAO-ENCLAVE" => "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
            "HOLD-V76-SEC-MIME-NO4B" => "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
            "HOLD-V76-CRM-CLEANUP" => "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
            "HOLD-V76-SEC-THROTTLE" => "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
            "HOLD-V77-TWENTY-CHANNEL" => "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
            "HOLD-V77-REMINDER-ASSIGN" => "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
            "HOLD-V77-POST-SEND-SMS" => "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
            "HOLD-V77-CAL-GUEST-JWT" => "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
            "HOLD-V77-PROBE-SLUG" => "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
            "HOLD-V77-WEBHOOK-SYS1" => "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
            "HOLD-V78-GW-USAGE" => "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
            "HOLD-V78-GW-CTX" => "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
            "HOLD-V78-GW-BUDGET" => "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
            "HOLD-V78-GW-POSTURE" => "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
            "HOLD-V78-STALE-STREAM" => "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001",
            "HOLD-V79-OAUTH-BASIC-LEASE" => "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
            "HOLD-V79-VAULT-VC2-SHRED" => "VAULT-CREDENTIAL-SHRED-AAD-001",
            "HOLD-V79-SHARED-SCRUB-OPCHAIN" => "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
            "HOLD-V79-MISSINGNESS-UTC-FHIR" => "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
            "HOLD-V80-OAUTH-FENCED-CAS-REVOKE" => "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
            "HOLD-V80-DELETE-TENANT-IDOR" => "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
            "HOLD-V80-MUSIC-OBS-4WAY-DDL" => "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            "HOLD-V80-BROWSER-COGNITIVE-DDL" => "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            "HOLD-V82-CRM-INDEX-GC" => "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
            "HOLD-V82-LEAD-DRAFT-GROUND" => "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
            "HOLD-V82-SECRETARY-DIGEST-COMPACT" => {
                "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001"
            }
            "HOLD-V82-DOVECOT24-SIEVE" => "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
            "HOLD-V82-TWENTY-MULTI-ENTITY" => "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001",
            "HOLD-V83-PLAID-REMOVE-DISCONNECT" | "HOLD-V83-GDPR-CRYPTO-SHRED" => {
                "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001"
            }
            "HOLD-V83-SYNC-NO-PHANTOM" | "HOLD-V83-STATELESS-ESTIMATOR" => {
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001"
            }
            "HOLD-V83-BIOSTAT-UTC-OFFSET" | "HOLD-V83-BIOSTAT-BESSEL-OBS" => {
                "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001"
            }
            "HOLD-V81-VAULT-KUBECTL-EXEC" => "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            "HOLD-V81-WORKER-504-PAD" => "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
            "HOLD-V81-WORKER-R84-PAD" => "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
            "HOLD-V81-WORKER-R82-PAD" => "EDGE-DO-WEBHOOK-REPLAY-TIMEOUT-AND-ATOB-GUARD-001",
            "HOLD-V81-EBPF-RING-UNSUPERVISED" => {
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001"
            }
            "HOLD-V81-STTY-STDIN-ECHO" => "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
            "HOLD-V81-PITR-UNIX-SOCKET" => "DR-PITR-TCP-READY-AND-CHECKED-RECOVERY-001",
            "HOLD-V81-TRAEFIK-NO-FLUSH" => "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
            "HOLD-V84-SUBSTRATE-HOST-HDR" => "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
            "HOLD-V84-MAIL-ACTIVE-TAUTOLOGY" => "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
            "HOLD-V84-OSV-SUMMARY-SCRAPE" => "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
            "HOLD-V84-ARCHIVE-CHMOD-0600" => "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
            "HOLD-V84-KUBECTL-DIFF-NOISE" => "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001",
            "HOLD-V85-ANCHOR-TIMEOUT-5S" => "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
            "HOLD-V85-PROXY-CIDR-BUCKET" => "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
            "HOLD-V85-TWENTY-PASS0-HYGIENE" => "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
            "HOLD-V85-EBPF-PGSTEAL-DELTA" => "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
            "HOLD-V86-SECRET-RAW-READ" => "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            "HOLD-V86-EBPF-UNVERIFIED-ELF" => "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
            "HOLD-V86-K8S-IMPLICIT-PROBE-TIMEOUT" | "HOLD-V86-K8S-RPC-PROXY-NO-READY" => {
                "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001"
            }
            "HOLD-V86-CLIPPY-WARN-ONLY" => "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
            "HOLD-V87-PROTOCOL-TAG-SKEW" => "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
            "HOLD-V87-EXPLORER-ENVFROM" => "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
            "HOLD-V87-WEB-MISSING-WG-CIDR" => "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
            "HOLD-V87-CRM-404-WEDGE" => "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
            "HOLD-V87-MAIL-DRIP-GUARD" => "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
            "HOLD-V88-PLAID-WH-JWT-SPLIT" | "HOLD-V88-PLAID-ITEM-REVOKE-SPLIT" => {
                "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001"
            }
            "HOLD-V88-GDPR-STAGED-OAUTH" | "HOLD-V88-SETTINGS-DELETE-STUB" => {
                "GDPR-CRYPTO-ERASURE-CLOSURE-001"
            }
            "HOLD-V88-BIOSTAT-OBSERVED-PSI" | "HOLD-V88-BIOSTAT-UTC-GLUCOSE" => {
                "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001"
            }
            "HOLD-V89-PIPE-DEADLOCK" => "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            "HOLD-V89-UNATTESTED-RAW-FD" => "SRV-FD-FSTAT-ZEROIZING-001",
            "HOLD-V89-MAIL-EDGE-TRIGGER" => "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
            "HOLD-V89-BETA-BLOCKCHAIN-ENV" => "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
            "HOLD-V89-ADMISSION-GAR-ALLOW" => "K8S-ADMISSION-POLICY-PARITY-001",
            "HOLD-V90-VAULT-EXEC-VERIFIER" => "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            "HOLD-V90-ZEROIZING-WRAP-LEAK" => "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            "HOLD-V90-BIDIR-PIPE-WAIT-OUTPUT" => "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            "HOLD-V90-DEFAULT-NS-PSA-AUTOMOUNT" => {
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001"
            }
            "HOLD-V90-SASL-WORLD-READABLE-RACE" => "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001",
            "HOLD-V91-HRANA-EXEC-BATCH-SPLIT" | "HOLD-V91-TRIGGER-NAIVE-SEMI-SPLIT" => {
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001"
            }
            "HOLD-V91-ANCHOR-ALREADY-200-SPLIT" => {
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001"
            }
            "HOLD-V91-SQLD-MIGRATE-NO-LEDGER" => "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
            "HOLD-V91-TRAEFIK-V3-HEADERSREGEXP-AND-SAN"
            | "HOLD-V91-K8S-DEPRECATED-V1-ENDPOINTS" => {
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001"
            }
            "HOLD-V92-PLAID-QUERY-TOKEN-SPLIT" | "HOLD-V92-PLAID-FAKE-FCRA-USER" => {
                "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001"
            }
            "HOLD-V92-SQLD-NAMESPACE-SPLIT" | "HOLD-V92-GDPR-DP-PSEUDONYM-SPLIT" => {
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001"
            }
            "HOLD-V92-BIOSTAT-PSEUDOREP-SPLIT" | "HOLD-V92-SETTLED-LEDGER-PENDING" => {
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001"
            }
            "HOLD-V93-QUOTA-SURGE-CEILING" => {
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001"
            }
            "HOLD-V93-VAP-HOST-SSH-GAP" => "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001",
            "HOLD-V93-TRUNCATE-TMP-WRITE" => "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
            "HOLD-V93-AI-GSD-UNVERIFIED-GAUGE" => {
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001"
            }
            "HOLD-V94-HRANA-STREAM-ERR-FALSE-POS"
            | "HOLD-V94-HRANA-CLEAR-IDLE-SPLIT"
            | "HOLD-V94-RECONNECT-EXEC-BATCH" => {
                "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001"
            }
            "HOLD-V94-HOTPATH-BLIND-ALTER" => "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-001",
            "HOLD-V94-YANKED-SERDE-229" => "CARGO-LOCK-NO-YANKED-SERDE-229-001",
            "HOLD-V95-K8S-SECRET-UNZEROIZED" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V95-SIBLING-MASKED-PIPE" => "SRV-PIPE-PER-FN-NO-SIBLING-MASK-001",
            "HOLD-V95-FILE-CREATE-TMP" => "FS-ATOMIC-TMP-NO-FILE-CREATE-OR-FS-WRITE-001",
            "HOLD-V95-SABLIER-REPLICAS-1" | "HOLD-V95-NETPOL-OMIT-PORTS-VAP" => {
                "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001"
            }
            "HOLD-V95-AI-GSD-TAUTOLOGY" => "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
            "HOLD-V96-MCP-EXEC-BATCH" | "HOLD-V96-ADAPTERS-EXEC-BATCH" => {
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002"
            }
            "HOLD-V96-GLOBAL-STATIC-CONN" | "HOLD-V96-BLIND-ALTER-KILT" => {
                "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002"
            }
            "HOLD-V96-UPS-NO-FD-CHECK" => "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
            "HOLD-V96-AGENT-SABLIER-WAKE" => "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
            "HOLD-V97-CL-TE-SMUGGLING" => "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
            "HOLD-V97-DUAL-STDOUT-STDERR-PIPE" => "SRV-PIPE-DUAL-STDOUT-STDERR-CONCURRENT-001",
            "HOLD-V97-K8S-FROM-LITERAL-ARGV" => "SEC-K8S-NO-FROM-LITERAL-SECRET-ARGV-001",
            "HOLD-V97-FAIL-OPEN-BETA-MIGRATE" => {
                "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001"
            }
            "HOLD-V97-FILE-CREATE-CHMOD-0600" => "FS-SECRET-ARCHIVE-MODE0600-AT-OPEN-001",
            "HOLD-V97-PROM-MISSING-HELP-TYPE" => "PROM-TEXTFILE-HELP-TYPE-COMPLETENESS-001",
            "HOLD-V98-STAGING-DYNAMIC-SQL"
            | "HOLD-V98-WEB-MISSING-STAGING-PURGE"
            | "HOLD-V98-API-SSOT-STAGING-BYPASS"
            | "HOLD-V98-TURSO-ROTATE-FAILOPEN" => "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            "HOLD-V98-PLAID-PENDING-STRIP"
            | "HOLD-V98-FINWINDOW-PENDING-INCLUDED"
            | "HOLD-V98-PHYSIO-NAN-SWS-SCALE"
            | "HOLD-V98-ENTROPY-DELTAH-PSEUDOCOUNT"
            | "HOLD-V98-PLAID-SYNC-MODIFIED-SKIPPED" => {
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001"
            }
            "HOLD-V99-RENAMED-BLIND-ALTER"
            | "HOLD-V99-NONCONST-DEFAULT-ALTER"
            | "HOLD-V99-TX-ALTER-TABLE"
            | "HOLD-V99-STATIC-CONN-POISON" => "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
            "HOLD-V99-SABLIER-HEAL-UNWATERMARKED" | "HOLD-V99-SABLIER-DASH-UNWATERMARKED" => {
                "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001"
            }
            "HOLD-V99-NUT-POLLONLY" => "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
            "HOLD-V100-ZERO-FILE-CREATE" => "FS-ZERO-FILE-CREATE-MODE-EXPLICIT-001",
            "HOLD-V100-DEK-FD-UNATTESTED" | "HOLD-V100-NETNS-UNZEROIZED-BODY" => {
                "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001"
            }
            "HOLD-V100-OPENMETRICS-INTERLEAVED" => "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
            "HOLD-V100-WAL-KUBECTL-NO-TIMEOUT" => "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001",
            "HOLD-V100-GZIP-FIXED-TRUNC" => "FS-GZIP-NO-SILENT-TRUNCATION-001",
            "HOLD-V101-ZERO-FS-WRITE" => "FS-PROD-ZERO-RAW-FS-WRITE-001",
            "HOLD-V101-TCP-SYNC-UNCHECKED" => "NET-TCP-SYNC-CHECKED-TIMEOUT-AND-CAP-001",
            "HOLD-V101-PSI-CMD-INVERSION" => "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001",
            "HOLD-V101-UDEV-START-NOOP" => "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
            "HOLD-V101-PROM-VALIDATOR-SKIP" => "PROM-COMMON-VALIDATOR-WIRED-001",
            "HOLD-V102-SRV-BLIND-ALTER" | "HOLD-V102-AGENT-BLIND-ALTER" => {
                "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001"
            }
            "HOLD-V102-CRM-CLEANUP-ORPHAN" | "HOLD-V102-CRM-PATCH-400" => {
                "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001"
            }
            "HOLD-V102-IMAP-ROLE-BYPASS" | "HOLD-V102-IMAP-UNDELETED-SKIP" => {
                "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001"
            }
            "HOLD-V102-LOCK-SERDE-JSON-154" => {
                "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001"
            }
            "HOLD-V103-DP-PEPPER-FALLBACK"
            | "HOLD-V103-SSOT-FK-SKIP-ERROR"
            | "HOLD-V103-CERT-BEFORE-STAGING" => "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            "HOLD-V103-HOTPATH-SYNC-DDL" => "HOTPATH-UNCACHED-DDL-001",
            "HOLD-V103-BESSEL-BIASED-POP" | "HOLD-V103-ENTROPY-BITS-IN-DOCAS" => {
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001"
            }
            "HOLD-V103-CARGO-AIS-BRAND-BLEED" => "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
            "HOLD-V104-EBPF-PID-TGID-SWAP" => "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            "HOLD-V104-EDGE-DO-REENTRANCY" => "EDGE-DO-FETCH-REENTRANCY-GUARD-001",
            "HOLD-V104-SSHD-NO-ROLLBACK" => "SRV-SSHD-LOCKDOWN-ATOMIC-ROLLBACK-001",
            "HOLD-V104-AI-GSD-UNTIMED-CMD" => "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            "HOLD-V104-CT-EQ-BRACE-PAD" => "SRV-CT-EQ-FIXED-DIGEST-001",
            "HOLD-V105-DID-ZERO-FALLBACK" => "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
            "HOLD-V105-GDPR-SHADOW-GAP" | "HOLD-V105-AUX-DB-LEGACY" => {
                "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001"
            }
            "HOLD-V105-MERCHANT-DIV-RAW" => {
                "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001"
            }
            "HOLD-V105-OSV-TAKE48-SHIFT" | "HOLD-V105-SBOM-PREFILTER-CAP" => {
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001"
            }
            "HOLD-V106-GDPR-NONATOMIC-FK" | "HOLD-V106-GDPR-RAW-CERT-UID" => {
                "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001"
            }
            "HOLD-V106-JWT-SHRED-BYPASS" | "HOLD-V106-OPFS-NO-CLEARSITE" => {
                "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001"
            }
            "HOLD-V106-DOCAS-LAMBDA-CANCEL" => {
                "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001"
            }
            "HOLD-V106-GTT-NONSTRICT-DDL" => "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
            "HOLD-V106-SIM-BRAND-BLEED" => {
                "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001"
            }
            "HOLD-V107-CONST-SECRET-READ" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V107-ALERT-CRIT-FLOOD" => "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
            "HOLD-V107-SQLITE-NO-BATCH" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V107-SMART-ID5-BLIND" => "HW-RELIABILITY-SMART-REALLOC-AND-UNCORRECT-001",
            "HOLD-V107-WORM-SIZE-SKIP" => "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
            "HOLD-V107-VERIFY-FAIL-OPEN" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V108-LOOP-SECRET-READ" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V108-PROMOTER-SQLITE-RAW" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V108-VERIFY-HW-FAIL-OPEN" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V108-DR-MODE-0777" | "HOLD-V108-DR-GUNZIP-UNBOUNDED" => {
                "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001"
            }
            "HOLD-V108-SSD-NO-STREAK" | "HOLD-V108-UPS-UNTIMED-SYSCTL" => {
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001"
            }
            "HOLD-V108-CF-UNTIMED-NODE" => "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001",
            "HOLD-V109-TLS-KEY-UNZEROIZED"
            | "HOLD-V109-IMDS-TOKEN-PLAIN"
            | "HOLD-V109-SASL-PLAIN-VEC" => "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
            "HOLD-V109-DOCKER-SECRET-ARGV" => "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001",
            "HOLD-V109-GPU-SMI-UNTIMED" | "HOLD-V109-GPU-TOKEN-PLAIN" => {
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001"
            }
            "HOLD-V109-HOST-OPS-UNTIMED" | "HOLD-V109-PROM-RELOAD-UNCHECKED" => {
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001"
            }
            "HOLD-V110-OTP-ZERO-FALLBACK" => "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
            "HOLD-V110-EMBED-JWT-UNSHREDDED" | "HOLD-V110-WEB-SHRED-FAILOPEN" => {
                "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001"
            }
            "HOLD-V110-MERCHANT-COLLINEAR" => "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
            "HOLD-V110-OSV-DELTA-BLIND" => {
                "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001"
            }
            "HOLD-V111-UDEV-0666" | "HOLD-V111-UDEV-NO-TRIGGER" => {
                "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001"
            }
            "HOLD-V111-HTTP-WIRE-SECRET" | "HOLD-V111-CAPSULE-PLAIN-READ" => {
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001"
            }
            "HOLD-V111-K3S-SECRET-JSON" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V111-SQLITE-WRAPPER" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V111-SUBPROC-UDEVADM" | "HOLD-V111-DR-HELPERS-UNTIMED" => {
                "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001"
            }
            "HOLD-V111-PITR-WAL-NO-0700" => "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
            "HOLD-V112-GDPR-ALIAS-GAP" => "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
            "HOLD-V112-MCP-SHRED-BYPASS" | "HOLD-V112-MCP-TWO-TX-DP" => {
                "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001"
            }
            "HOLD-V112-SECRET-SLICE-CTEQ" => "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
            "HOLD-V112-CAUSAL-GCOMP-VAR" => "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
            "HOLD-V112-SIM-APP-BRAND" => "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
            "HOLD-V113-SYSTEMD-NO-TIMEOUT" | "HOLD-V113-MAIL-CERT-EROFS" => {
                "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001"
            }
            "HOLD-V113-HTTP-SYNC-ZEROIZE" => "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
            "HOLD-V113-FAULT-UNBOUNDED-CMD" => "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001",
            "HOLD-V113-UPS-ZOH-DROP" => "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
            "HOLD-V113-VERIFY-RAW-CMD" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V113-AI-GSD-RAW-CMD" => "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            "HOLD-V114-UNSUB-GET-MUTATES" => "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
            "HOLD-V114-NURTURE-BYPASS-HITL" => {
                "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001"
            }
            "HOLD-V114-LEAD-NAME-AS-EMAIL" => {
                "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001"
            }
            "HOLD-V114-BREVO-EDGE-PARITY" => "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
            "HOLD-V115-NURTURE-BURN-RETRY" => "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
            "HOLD-V115-FELLEGI-SELF-DOMAIN" => "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
            "HOLD-V115-RFC2047-QUOTED-HDR" => "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
            "HOLD-V115-EDGE-UNSUB-BURST" => "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
            "HOLD-V116-PROMOTER-SHARE2-RESP" | "HOLD-V116-HTTP-HDR-SECRET-PLAIN" => {
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001"
            }
            "HOLD-V116-DAEMON-NOSWAP-MISSING" => "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
            "HOLD-V116-ASYNC-TOKIO-CMD-UNTIMED" | "HOLD-V116-SHELL-CHOWN" => {
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001"
            }
            "HOLD-V116-WAL-SQLITE-UNTIMED" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V116-PROM-UPS-BLIND" => "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
            "HOLD-V117-EXTRACTED-CRATE-DUP" => "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
            "HOLD-V117-CHOKEPOINT-SHRED-BYPASS" | "HOLD-V117-ASYNC-ORCH-SHRED-GAP" => {
                "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001"
            }
            "HOLD-V117-BROWSER-IDB-UNSCOPED" => {
                "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001"
            }
            "HOLD-V117-META-COCHRAN-QI-GAP" => "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
            "HOLD-V118-BREVO-PUT-MISSING" => "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
            "HOLD-V118-REPLY-HALT-OR-OPTOUT-BYPASS" => {
                "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001"
            }
            "HOLD-V118-POSTFIX-NO-SENDER-SASL" => {
                "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001"
            }
            "HOLD-V118-FELLEGI-ASYM-SUBDOMAIN" => {
                "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001"
            }
            "HOLD-V118-SUBDOMAIN-DNS-UNVERIFIED" => {
                "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001"
            }
            "HOLD-V119-UNIVERSAL-CRATE-SUBPROC" => "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
            "HOLD-V119-UNIVERSAL-FS-SHELLOUT" => "FS-NO-SHELLOUT-UNIVERSAL-001",
            "HOLD-V119-SECRET-JSON-DOM-LEAK" => "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
            "HOLD-V119-PROM-VMSWAP-PARITY" => "PROM-PROTECTED-VMSWAP-PARITY-001",
            "HOLD-V119-STEWARD-GROUNDING-AND-CAT" => {
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001"
            }
            "HOLD-V120-PHANTOM-AGENT-HOST" => "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
            "HOLD-V120-EDGE-PUBLIC-STATELESS-LOOP" => {
                "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001"
            }
            "HOLD-V120-TWILIO-STATIC-HOST" => "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
            "HOLD-V120-STAGE24-UNSUPPRESSED" => {
                "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001"
            }
            "HOLD-V120-MEETING-NO-ENTITY-GUARD" => "CELL-STORE-MEETING-ENTITY-GUARD-001",
            "HOLD-V120-BANDIT-TWO-STAGE-GATE" => "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
            "HOLD-V120-SOCIAL-IG-NO-READY-POLL" => "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
            "HOLD-V120-SWEEPS-RETIRED-REPO-OR-DMARC" => {
                "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001"
            }
            "HOLD-V121-VAULT-BACKUP-AAD" => "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
            "HOLD-V121-VOTE-LEN-MIN" | "HOLD-V121-BLOCKCHAIN-NO-NBF" => {
                "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001"
            }
            "HOLD-V121-AB-SHRUNK-FAMILY" | "HOLD-V121-CV-EXPLAINED-CLAMP" => {
                "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001"
            }
            "HOLD-V122-GOV-STATE-ARRAY-ONLY" | "HOLD-V122-GOV-COLD-SLEW-AND-DENIALS" => {
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001"
            }
            "HOLD-V122-COMMON-SSOT-DRIFT" => "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
            "HOLD-V122-ZEROIZING-DERIVE-DEBUG" => "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
            "HOLD-V122-BEARER-PARTIAL-CMP-AND-GSD-PHASE" => {
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001"
            }
            "HOLD-V123-TOOLCHAIN-COMPONENTS" => "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
            "HOLD-V123-ORG-SAT-AND-ENRICH" => "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
            "HOLD-V123-IMAP-SIEVE-BIJECTION" => "IMAP-HEADER-SIEVE-BIJECTION-001",
            "HOLD-V123-OPENALEX-FAILCLOSED" => "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
            "HOLD-V123-STAT-INEQUALITY-SIGN" => "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
            "HOLD-V123-LINKEDIN-REDDIT-STRIPE-MRR" => {
                "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001"
            }
            "HOLD-V124-REVERSE-DAG-SIM-CARGO" => "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
            "HOLD-V124-SW-AUTH-API-CACHE" | "HOLD-V124-LOGOUT-CACHE-SKIP" => {
                "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001"
            }
            "HOLD-V124-AUTH-REDIRECT-MASKS-410" | "HOLD-V124-VAULT-WRITER-UNSHREDDED" => {
                "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001"
            }
            "HOLD-V124-STRATIFIED-UNBOUNDED" | "HOLD-V124-OUTLIERS-PARTIAL-CMP" => {
                "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001"
            }
            "HOLD-V125-COMMON-ATOMIC-SHA-SSOT" => {
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001"
            }
            "HOLD-V125-UPS-NO-SETTLE-OR-UDEV-START" | "HOLD-V125-BIDIR-UDEV-PARITY" => {
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001"
            }
            "HOLD-V125-GSD-VERIFIED-WIPED" => "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
            "HOLD-V125-COOLER-RED-AND-PROM-SYMPTOMS" => {
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001"
            }
            "HOLD-V126-STAGE-DIR-NO-CREATE-DIR-ALL" => {
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001"
            }
            "HOLD-V126-FD-OR-SHA256-SSOT-DRIFT" => "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            "HOLD-V126-STEWARD-CAT-OR-NO-DEDUP" => {
                "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001"
            }
            "HOLD-V126-REQWEST-ERR-URL-LEAK" | "HOLD-V126-REQWEST-MATCH-URL-LEAK" => {
                "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001"
            }
            "HOLD-V127-AI-SLOT-FLOOR-OR-TOOLS" => "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
            "HOLD-V127-OPENDKIM-OMIT-UNSUB" => "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
            "HOLD-V127-GITHUB-404-OR-NXDOMAIN" => "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
            "HOLD-V127-EDGE-REPLAY-PREFLIGHT" => "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
            "HOLD-V127-SABLIER-WAKE-OR-DRAFT" => "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
            "HOLD-V128-UNIVERSAL-SSOT-FLOCK-OR-SHA" => {
                "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001"
            }
            "HOLD-V128-SHM-DEAD-PID-OR-SPSC-RING" => {
                "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001"
            }
            "HOLD-V128-UPS-NYQUIST-POLLINTERVAL-OR-PARITY" => {
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001"
            }
            "HOLD-V129-CRM-SCHEMA-OR-STAGE-A" => {
                "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001"
            }
            "HOLD-V129-EXTERNAL-LOCK" => "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
            "HOLD-V129-DAILY7-OR-UI-AUTH" => "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
            "HOLD-V129-FRESHPROTOCOL-OR-EVE" => "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
            "HOLD-V130-ANCHOR-BOLA-OR-APIKEY" => "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
            "HOLD-V130-SHRED-FAILOPEN-OR-503" => {
                "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001"
            }
            "HOLD-V130-BROWSER-CURSOR-OR-DRAFT" => {
                "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001"
            }
            "HOLD-V130-BIOSTAT-STABILITY-OR" => "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
            "HOLD-V130-SYNC-FOUNDATIONS-SKIP" => "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
            "HOLD-V131-SUBSTRATE-UNBOUNDED-CACHE" => {
                "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001"
            }
            "HOLD-V131-DO-WATCHDOG-NO-RETENTION" => {
                "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001"
            }
            "HOLD-V131-SMART-ATTEST-UNCHECKED" => {
                "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001"
            }
            "HOLD-V131-FS-NOFOLLOW-OR-RECREATE" => {
                "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001"
            }
            "HOLD-V132-DIDKEY-SYMMETRIC-OR-RAW" => "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
            "HOLD-V132-SQLD-NO-HRANA-NS" => "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
            "HOLD-V132-CRM-STRING-OR-BLIND-TOMBSTONE" => {
                "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001"
            }
            "HOLD-V132-MIDNIGHT-ZERO-ROLLUP" => "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
            "HOLD-V132-CSP-UNSAFE-INLINE-OR-SFS" => "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
            "HOLD-V132-SUBSTRATE-VALIDATOR-ALIAS" => {
                "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001"
            }
            "HOLD-V132-POSTFIX-HEADER-CHECKS" => "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
            "HOLD-V133-PLAID-RETIRED-OR-UNCONSENTED" => {
                "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001"
            }
            "HOLD-V133-KALSHI-NO-ED25519" => "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
            "HOLD-V133-OAUTH-REFRESH-GAP" => "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
            "HOLD-V133-WEARABLE-NO-ENVELOPE" => "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
            "HOLD-V133-ANDROID-HC-MANIFEST" => {
                "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001"
            }
            "HOLD-V134-HOST-ETC-OR-SYSTEMD-DUAL-ENV" => {
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001"
            }
            "HOLD-V134-ZEROIZE-UNZEROIZED-INTERMEDIATE" => {
                "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001"
            }
            "HOLD-V134-BIN-RECREATE-OR-DOTENV-SSOT" => {
                "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001"
            }
            "HOLD-V134-NUT-SIGUSR1-OR-FLIPPER-RACE" => {
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001"
            }
            "HOLD-V135-SQLD-WIRE-HOST-OR-ADMIN" => "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
            "HOLD-V135-DR-ZAPLIT-SQLD-OMIT" => "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            "HOLD-V135-INGRESS-APP-ZAPLIT-WILDCARD" => {
                "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001"
            }
            "HOLD-V135-CRM-PERSISTENT-JOIN" => "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
            "HOLD-V135-CF-DEPLOY-NO-REPLAY-SYNC" => "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
            "HOLD-V135-MAIL-DEAD-HAPROXY-RELAY" => "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
            "HOLD-V136-SCALE-SQLD-OR-CLOUDFLARED-OR-SKMEM" => {
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001"
            }
            "HOLD-V136-UDEV-BIND-MODE-CLOBBER" => {
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001"
            }
            "HOLD-V136-EVE-DB-CACHE-OR-SYNC-VERIFY" => {
                "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001"
            }
            "HOLD-V136-COMMON-TIME-OR-CT-ZEROIZE" => {
                "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001"
            }
            "HOLD-V137-SYNC-DISCOVER-ACCOUNTS" => "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
            "HOLD-V137-VAULT-REVOKE-PARTIAL" => {
                "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001"
            }
            "HOLD-V137-OAUTH-SANDBOX-HARDCODED" => {
                "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001"
            }
            "HOLD-V137-BIOSTAT-R2-CLAMP" => "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
            "HOLD-V137-BIOSTAT-KENDALL-UNTIED" => "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
            "HOLD-V138-SELFHOST-PREBUILT-OR-SQLD-UNAUTH" => {
                "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001"
            }
            "HOLD-V138-FRESHPROTOCOL-NS-COLLISION" => {
                "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001"
            }
            "HOLD-V138-FRESHPROTOCOL-SILENT-RECONCILE" => {
                "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001"
            }
            "HOLD-V139-LEGACY-STAGING-MOD" => "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
            "HOLD-V139-MCP-ANALYTICS-MISSING" => "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
            "HOLD-V139-OAUTH-UPSERT-UNSHREDDED" => "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
            "HOLD-V139-ANDROID-FEDERATED-BRIDGE" => {
                "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001"
            }
            "HOLD-V139-JS-OPEN-REDIRECT" => "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
            "HOLD-V139-FDR-POST-FILTER" => "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
            "HOLD-V139-BCA-DENOM-OR-RANK-TIE" => "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
            "HOLD-V139-CHI2-ROUND-OR-TTEST-NORM" => {
                "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001"
            }
            "HOLD-V140-SQLD-ADMIN-OR-NETPOL" => {
                "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001"
            }
            "HOLD-V140-SQLD-85PCT-CGROUP-OR-LEAN" => {
                "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001"
            }
            "HOLD-V140-TIME-ISO-OR-STAMP-SSOT" => {
                "CLEAN-SEP-UNIVERSAL-UNIX-TIME-ISO-AND-SQLITE-STAMP-SSOT-001"
            }
            "HOLD-V140-DUAL-L4-UDEV-OR-DAC" => {
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001"
            }
            "HOLD-V141-DID-SEED-DR-OMIT" => "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
            "HOLD-V141-ZAPLIT-UI-DOM-OR-KEYRING" => {
                "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001"
            }
            "HOLD-V141-ZAPLIT-TELEMETRY-OR-COMPOSE" => {
                "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001"
            }
            "HOLD-V141-ZAPLIT-CLEANUP-OR-DLQ-IPV6" => {
                "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001"
            }
            "HOLD-V142-ENV-SECRET-ZEROIZE" => "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            "HOLD-V142-STORAGE-ENDURANCE-MEMHIGH" => {
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001"
            }
            "HOLD-V142-PROMOTER-MULTI-NS-METASTORE" => {
                "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001"
            }
            "HOLD-V142-SQLD-ADMIN-BASIC-AUTH" => "SQLD-ADMIN-API-BASIC-AUTH-CONTRACT-001",
            "HOLD-V143-APOLLO-UNLOCKED-QUOTA" => "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
            "HOLD-V143-DR-VERIFY-SKIP-RESTORE" => {
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001"
            }
            "HOLD-V143-FORMS-RAW-JSON" => "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
            "HOLD-V143-CLOUDRUN-PROJECT-IAM" => {
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001"
            }
            "HOLD-V144-PER-NS-JWT-OR-FAILBACK" => {
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001"
            }
            "HOLD-V144-HRANA-BATON-HEAL" => "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
            "HOLD-V144-REDIS-OR-DOCUMENSO-JOB" => {
                "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001"
            }
            "HOLD-V144-BARE-GET-NAMESPACE" => {
                "SQLD-ADMIN-API-VALID-ROUTES-NO-BARE-GET-NAMESPACE-001"
            }
            "HOLD-V145-IOS-FEDERATED-BRIDGE" => {
                "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001"
            }
            "HOLD-V145-JS-DOM-XSS-OR-REDIRECT" => "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
            "HOLD-V145-STRICT-FOUNDATION-OFF" => "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
            "HOLD-V145-SIM-STEP-BUCKET-T" => {
                "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001"
            }
            "HOLD-V145-META-AIC-JUMP-OR-TY-RSS" => {
                "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001"
            }
            "HOLD-V146-JWT-SSOT" => "CLEAN-SEP-COMMON-SQLD-JWT-SSOT-001",
            "HOLD-V146-INGRESS-COREDNS" => "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
            "HOLD-V146-FAILBACK-ATTEST" => "DR-FAILBACK-RECONCILE-ATTESTED-001",
            "HOLD-V146-PG-VACUUM-FULL" => "PG-NO-AUTO-VACUUM-FULL-001",
            "HOLD-V146-SYSTEMONE-SRV" => "SRV-SYSTEMONE-THEOREM8-CPU-001",
            "HOLD-V146-FC-PORT-SPLIT" => "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
            "HOLD-V146-FC-CACHE-BOUND" => "FC-USER-DB-CACHE-BOUND-001",
            "HOLD-V146-AGT-SYSTEMONE" => "AGT-SYSTEMONE-SERIALIZED-TIMEOUT-001",
            "HOLD-V147-PROMOTER-LEX-OFFSET" => {
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001"
            }
            "HOLD-V147-SELFHOST-DOCKERFILE-ENV" => {
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001"
            }
            "HOLD-V147-SQLD-ADMIN-RAW-BASIC" => {
                "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001"
            }
            "HOLD-V147-ZAPLIT-N8N-UI-CSS" => {
                "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001"
            }
            "HOLD-V148-ESCAPE-HTML-QUOTES" | "HOLD-V148-AI-CHAT-MARKDOWN" => {
                "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001"
            }
            "HOLD-V148-DATA-PLANE-NS" => "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
            "HOLD-V148-HEDGES-KENDALL-SWEEP" => {
                "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001"
            }
            "HOLD-V149-SQLD-HRANA-NAMESPACE" => "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
            "HOLD-V149-PILOT-VAULT-BACKUP-AAD" => {
                "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001"
            }
            "HOLD-V149-URI-SRC-ESCAPE-HTML" => "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
            "HOLD-V149-SCALE-INVARIANT-SOBOL" => {
                "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001"
            }
            "HOLD-V149-MODULAR-RPC-LOCK" => "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
            "HOLD-V150-HARDCODED-SDX" => "SRV-NO-HARDCODED-SDX-BLOCK-PATH-001",
            "HOLD-V150-CHASSIS-STAMP" => "SRV-CHASSIS-KDF-MIGRATION-AND-UNLOCK-STAMP-001",
            "HOLD-V150-FAILBACK-WORM" => "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
            "HOLD-V150-DR-SSD-L1" => "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
            "HOLD-V150-FC-DEBUG-SSOT" => "FC-SECRET-STRUCT-REDACTED-DEBUG-AND-SQLD-SSOT-001",
            "HOLD-V151-USB-ENDURANCE-SDX" => "SRV-USB-ENDURANCE-UUID-NO-SDX-KEY-001",
            "HOLD-V151-SILICON-RTC-FALLACY" => "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
            "HOLD-V151-PROMOTER-X-NS" => "PROMOTER-CLOUDRUN-X-NAMESPACE-NO-HOST-OVERRIDE-001",
            "HOLD-V151-TF-PROMOTER-SA" => "TF-PROMOTER-SECRET-MANAGER-AND-SA-PARITY-001",
            "HOLD-V152-REPLICA-CLOUDCLIENT" => "SQLD-REPLICA-CLOUDCLIENT-AND-BROWSER-HRANA-NS-001",
            "HOLD-V152-NATIVE-KEYCHAIN-NAV" => {
                "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001"
            }
            "HOLD-V152-DP-LATTICE-SENS" => "DP-DISCRETE-LATTICE-SENSITIVITY-AND-BUDGET-LOCK-001",
            "HOLD-V152-CAUSAL-WETLAB-OLS" => {
                "BIOSTAT-CAUSAL-BACKDOOR-AND-WETLAB-OLS-SCALE-EQUIVARIANCE-001"
            }
            "HOLD-V152-VAULT-MODULAR-LOCK" => {
                "CLEAN-SEP-FOUNDATION-LOCK-TAG-AND-CROSS-PALLET-DOCTOR-001"
            }
            "HOLD-V153-SQLD-CONSUMER-NS" => "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
            "HOLD-V153-TF-DEFAULT-COMPUTE-SA" => "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
            "HOLD-V153-EVE-BLOCKS-PRUNING" => {
                "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001"
            }
            "HOLD-V153-EDGE-FAST-RETRY" => "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
            "HOLD-V153-USB-ROOTHUB-PM" => "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
            "HOLD-V153-NEXT-INTL-POSTS" => "WEB-NEXT-INTL-POSTS-LOCALE-KEY-PARITY-001",
            "HOLD-V154-WORKSPACE-SQLD" => "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            "HOLD-V154-EDGE-SAFE-REPLAY" => {
                "EDGE-FAILOVER-GATEWAY-ONLY-AND-RFC9110-SAFE-REPLAY-001"
            }
            "HOLD-V154-ANDROID-BIOMETRIC" => {
                "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001"
            }
            "HOLD-V154-DP-ERFCX-L2CLIP" => {
                "DP-VECTOR-L2-CLIP-AND-SCALED-ERFCX-ANALYTIC-GAUSSIAN-001"
            }
            "HOLD-V154-BIOSTAT-FDR-FUNNEL" => {
                "BIOSTAT-FDR-F64-DUVAL-TWEEDIE-AND-SCALE-FREE-SENSITIVITY-001"
            }
            "HOLD-V155-FC-UI-MONOCHROME" => "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001",
            "HOLD-V155-AGENTS-GEMINI4" | "HOLD-V155-AGENTS-SANDBOX" => {
                "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001"
            }
            "HOLD-V156-ZERO-CLOUDCLIENT" => "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001",
            "HOLD-V156-HTTP-DEBUG-ASSERT" => "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001",
            "HOLD-V156-MCP-SANDBOX-GATE" => "MCP-SANDBOX-SCOPE-ISOLATION-AND-ENV-GATE-001",
            "HOLD-V156-FL-AAD-V2-DEDUP" => {
                "FL-CANONICAL-LENGTH-PREFIXED-AAD-AND-ONE-HUMAN-ONE-VOTE-001"
            }
            "HOLD-V156-BIOSTAT-META-CAUSAL" => {
                "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001"
            }
            "HOLD-V157-LOCALCLIENT-BOUNDARY" => {
                "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001"
            }
            "HOLD-V157-VAULT-BACKUP-SIDECAR" => {
                "VAULT-BACKUP-REMOTE-REPLICA-AND-SIDECAR-ZEROIZE-001"
            }
            "HOLD-V157-AI-METRICS-COHESION" => "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001",
            "HOLD-V157-HTTP-PATH-DEBUG-ASSERT" => "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001",
            "HOLD-V157-BIOSTAT-NIST-FL" => "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001",
            "HOLD-V158-SLA-SWITCHER" => "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001",
            "HOLD-V158-HYBRID-ESCALATION" => "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001",
            "HOLD-V158-AMPERE-UPS-CAP" => "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001",
            "HOLD-V158-LIVING-BACKLOG" => "AIS-LIVING-BACKLOG-SORTED-SCHEMA-001",
            "HOLD-V159-SOVEREIGN-LOCAL" => "AI-SOVEREIGN-LOCAL-ZERO-GEMINI-FALLBACK-001",
            "HOLD-V159-PROMPT-MANIFEST" => "AI-PROMPT-MANIFEST-NO-TAIL-LOSS-001",
            "HOLD-V159-BACKLOG-OPP-SPAN" => "AIS-BACKLOG-OPPORTUNITY-AND-SYMBOL-SPAN-001",
            "HOLD-V159-AMPERE-NOMMAP" => "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001",
            "HOLD-V160-RETIRED-MODEL" => "AIS-ROUTER-NO-RETIRED-MODEL-001",
            "HOLD-V160-IDLE-WATERFALL" => "AI-IDLE-WATERFALL-NO-WALLCLOCK-NOCTURNAL-001",
            "HOLD-V160-TELEMETRY-GATE" => "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001",
            "HOLD-V160-COHESIVE-CLI" => "AIS-COHESIVE-CONTEXT-PACK-AND-TELEMETRY-001",
            "HOLD-V160-MULTIVENDOR-UPS" => "SRV-UPS-MULTIVENDOR-PEUKERT-SCALING-001",
            "HOLD-V161-PLATFORM-SHARED-DB" | "HOLD-V161-OFFER-MEDIA-LOCAL" => {
                "PLATFORM-DB-AND-OFFER-MEDIA-SHARED-DB-001"
            }
            "HOLD-V161-EDGE-ARRAYBUFFER" => "EDGE-WORKER-STREAMING-PASS-THROUGH-001",
            "HOLD-V161-AUTH-UA-TTL" => "AUTH-NO-USER-AGENT-TTL-ESCALATION-001",
            "HOLD-V161-BIOSTAT-SCALE-EQUIV" => "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001",
            "HOLD-V162-PAID-CANARY-TIER" => "AI-HYBRID-PAID-CANARY-TIER-AND-SPEND-001",
            "HOLD-V162-MORNING-REPORT" => "AI-MORNING-REPORT-AND-BUDGET-LEDGER-001",
            "HOLD-V162-SYSTEMD-RW-PATHS" => "SRV-SYSTEMD-OPTIONAL-RW-PATHS-001",
            "HOLD-V163-SPLIT-BRAIN-WIRING" => "COMPOSITION-ROOT-NO-SPLIT-BRAIN-LOCAL-DB-001",
            "HOLD-V163-GDPR-CLOSURE" => "GDPR-SHARED-DB-SCHEMA-CLOSURE-001",
            "HOLD-V163-SIGNED-LIMIT" => "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001",
            "HOLD-V163-INLINE-HTML-CSP" => "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001",
            "HOLD-V163-OLAP-CHAN" => "BIOSTAT-OLAP-CHAN-VARIANCE-NO-TEXTBOOK-CANCELLATION-001",
            "HOLD-V163-HONEST-R2" => "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001",
            "HOLD-V164-PORTFOLIO-CURSOR" | "HOLD-V164-AUTOCODE-CAP-STALL" => {
                "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001"
            }
            "HOLD-V164-AGENT-WAL-SLUG" => "AI-AGENT-ISOLATED-WAL-STORE-AND-DR-SLUG-001",
            "HOLD-V164-ZAPLIT-AGENT-AUTH" | "HOLD-V164-SCHED-UNSTARVE" => {
                "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001"
            }
            "HOLD-V164-QWEN4-ENGRAM" => "SRV-QWEN4-ENGRAM-MMAP-AND-CUTOVER-001",
            "HOLD-V165-HOSTED-DB-ALL" => "HOSTED-REMOTE-DB-FAIL-CLOSED-ALL-SURFACES-001",
            "HOLD-V165-MCP-ALLOWLIST" => "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001",
            "HOLD-V165-CSV-DEFANG" => "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001",
            "HOLD-V165-SIM-PAGINATION" => "HTTP-UNBOUNDED-PAGINATION-LIMIT-CLAMP-001",
            "HOLD-V165-BIOSTAT-SSTOT" => "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001",
            "HOLD-V165-LEAN-SIGNED-R2" => "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001",
            "HOLD-V166-UPS-OFFDELAY" | "HOLD-V166-UPS-UNCLIP" => {
                "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001"
            }
            "HOLD-V166-IVY-MOE-SHARE" | "HOLD-V166-QWEN36-DEFAULT" => {
                "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001"
            }
            "HOLD-V166-AUTOCODE-NO-DRYRUN" | "HOLD-V166-AUTOCODE-JOURNAL" => {
                "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001"
            }
            "HOLD-V166-UNGATED-CELL" | "HOLD-V166-SCHED-RED-BLUE" => {
                "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001"
            }
            "HOLD-V167-STAGING-SPLIT-BRAIN" => "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001",
            "HOLD-V167-SHARED-WIRING-SQLD-NS" => "SHARED-WIRING-SQLD-NAMESPACE-URL-PARITY-001",
            "HOLD-V167-CSV-CWE1236-SORT" => "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001",
            "HOLD-V167-PLAID-CLEARTEXT-HTTP" => "DEBUG-DB-DOWNLOAD-ADMIN-AND-NOSNIFF-001",
            "HOLD-V167-BAYLOR-FAKE-JITTER" => "BIOSTAT-NO-FAKE-BOOTSTRAP-OR-BIO-TAUTOLOGY-001",
            "HOLD-V167-BESSEL-POP-DIVISOR" => "BIOSTAT-PHIPSON-SMYTH-AND-BESSEL-SUMMARY-001",
            "HOLD-V168-BACKLOG-TELEMETRY" => {
                "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001"
            }
            "HOLD-V168-AUTOCODE-700-CAP" => {
                "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001"
            }
            "HOLD-V168-SENSORS-FEEDERS" => "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001",
            "HOLD-V168-MODEL-VAULT" => {
                "SRV-SOVEREIGN-MODEL-VAULT-GGUF-MAGIC-AND-ARCHIVE-MIRROR-001"
            }
            "HOLD-V169-DRAFTS-ACL" => "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001",
            "HOLD-V169-BOARD-RECAP" => "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001",
            "HOLD-V169-CRM-PRINCIPAL" => "AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001",
            "HOLD-V169-DOCUMENSO-SEED" => "AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001",
            "HOLD-V170-PORTFOLIO-BUDGET" => "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001",
            "HOLD-V170-NONEMPTY-DIFF" => "AUTOCODE-BASELINE-NO-FMT-AND-NONEMPTY-DIFF-GATE-001",
            "HOLD-V170-IMAP-LITERAL" => "IMAP-DRAFTS-LITERAL-NO-SMTP-DOTSTUFF-AND-SENDER-NAME-001",
            "HOLD-V170-POSTHOG-PROXY" => {
                "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001"
            }
            "HOLD-V170-DOCUMENSO-WAKE" => "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001",
            "HOLD-V171-STRIPE-BOLA" => "STRIPE-CONNECT-BOLA-AND-BFLA-001",
            "HOLD-V171-VAULT-HOSTED" => "VAULT-GUARD-HOSTED-FAIL-CLOSED-001",
            "HOLD-V171-EDGE-WORKER" => "EDGE-WORKER-FAILOVER-BODY-AND-HEADERS-001",
            "HOLD-V171-THEFT-CLAMP" => "SIM-THEFT-DOCAS-CLAMP-AND-CCN-001",
            "HOLD-V171-SIM-EXTRACTORS" => "BIOSTAT-NO-SYNTHETIC-EXTRACTOR-FORMULAS-001",
            "HOLD-V172-QUEUE-BIJECTION" => "AGT-QUEUE-BIJECTION-AND-HITL-DISPATCH-R151-001",
            "HOLD-V172-SAME-ORIGIN-PROBE" => "AGT-PROBE-SAME-ORIGIN-REDIRECT-R151-002",
            "HOLD-V172-AUTOCODE-CURSOR" => {
                "AUTOCODE-FAIR-CURSOR-UNIFORM-CHECK-AND-BLOB-DEDUP-R151-003"
            }
            "HOLD-V172-POSTHOG-PARITY" => "FC-POSTHOG-PROXY-PARITY-AND-HOST-ONLY-COOKIE-R151-004",
            "HOLD-V172-SRV-POSTHOG" => "SRV-MULTI-ENTITY-POSTHOG-AND-EDGE-CSP-R151-005",
            "HOLD-V173-TWENTY-ENUM" => "AGT-TWENTY-SELECT-ENUM-BIJECTION-R152-001",
            "HOLD-V173-REDTEAM-CSP" => "AGT-REDTEAM-STRICT-CSP-DIRECTIVES-R152-002",
            "HOLD-V173-CRM-MERGE" => "AGT-CRM-NATIVE-MERGE-DEDUP-R152-003",
            "HOLD-V173-ZAPLIT-CSP" => "WEB-ZAPLIT-TISM-STRICT-CSP-NO-UNSAFE-EVAL-R152-004",
            "HOLD-V173-AUTOCODE-INCR" => "AUTOCODE-NONINCREMENTAL-JOBS2-AND-HEALTH-R152-005",
            "HOLD-V174-DEST-REFUND" => "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001",
            "HOLD-V174-OFFER-BFLA" => "STRIPE-CONNECT-DESTINATION-REFUND-AND-OFFER-BFLA-001",
            "HOLD-V174-EDGE-XREALIP" => "EDGE-WORKER-XREALIP-SCRUB-001",
            "HOLD-V174-SIM-LIVENESS" => "SIM-ECONOMICS-MEANING-PSI-PIPELINE-LIVENESS-001",
            "HOLD-V174-GAME-GDP" => "BIOSTAT-NO-GAMETHEORY-OR-GDP-SCALE-TAUTOLOGY-001",
            "HOLD-V175-COMMA-FASTCHECK" => "AGT-TWENTY-SELECT-NO-COMMA-AND-FASTCHECK-R153-001",
            "HOLD-V175-SANITIZER-NEWLINE" => {
                "AGT-LLM-SANITIZER-WHITESPACE-AND-SYNTAX-FIDELITY-R153-002"
            }
            "HOLD-V175-AUTOCODE-QUARANTINE" => {
                "AUTOCODE-WRITEAHEAD-QUARANTINE-AND-DEADLINE-R153-003"
            }
            "HOLD-V175-CANARY-CAL-CSRF" => "AGT-CANARY-CAL-CSRF-PARITY-AND-P3-AUTORESOLVE-R153-004",
            "HOLD-V175-SABLIER-LEASE" => {
                "AGT-SABLIER-LEASE-CACHE-AND-UNCONDITIONAL-EPOCH-REQUEUE-R153-005"
            }
            "HOLD-V176-SETTLEMENT-CONVERGE" => {
                "STRIPE-CONNECT-CANONICAL-SETTLEMENT-CONVERGENCE-001"
            }
            "HOLD-V176-REPORT-REPO-HARDENED" => {
                "LIBSQL-HARDENED-CONN-AND-TX-WIDE-DRAWDOWN-IDEMPOTENCY-001"
            }
            "HOLD-V176-EDGE-XFF-CANON" => "EDGE-WORKER-XFF-TRUECLIENTIP-CANONICAL-001",
            "HOLD-V176-BTOK-FAILOPEN" => "STRIPE-BTOK-NO-EGRESS-AND-VAULT-USER-SCOPED-DDL-001",
            "HOLD-V176-SIM-BATCH-MODE" => {
                "SIM-VERIFICATION-MODE-PROPAGATION-AND-HYPOTHESIS-HONESTY-001"
            }
            "HOLD-V176-SIM-SERVICE-META" => "SIM-SERVICE-EMPIRICAL-META-AND-LIVE-DOCAS-STATE-001",
            "HOLD-V177-EPOCH-GRACE-HB" => "SRV-EPOCH-GRACE-STOPS-HEARTBEAT-BEFORE-POST-001",
            "HOLD-V177-HDPARM-BY-ID" => "SRV-HDPARM-BY-ID-NO-SDX-LETTER-COLLISION-001",
            "HOLD-V177-UPS-CPS-WILDCARD" => "SRV-UPS-CPS-WILDCARD-HID-AND-USB-DEVNUM-001",
            "HOLD-V177-RTX3060-SERVER-DRV" | "HOLD-V177-AMPERE-THERMALS" => {
                "SRV-RTX3060-CUTOVER-SERVER-DRIVER-CUDA128-AND-AMPERE-THERMALS-001"
            }
            "HOLD-V177-PRO-SSD-MOUNT" => "SRV-PRO-SSD-LUKS2-CHASSIS-MOUNT-AND-PCIE-X16-001",
            "HOLD-V177-SRV-BLEED" => "CLEAN-REPO-SEPARATION-SHIGAKI-SRV-HOST-ISOLATION-001",
            "HOLD-V178-MIGRATION-CLOSURE" => "CLEAN-SEP-MIGRATION-BOUNDARY-CLOSURE-001",
            "HOLD-V178-CAPABILITY-SYNC" => "STRIPE-CONNECT-CAPABILITY-STATUS-SYNC-001",
            "HOLD-V178-BOLT-FAILOPEN" => "BOLT-OUTBOX-DATA-FAILCLOSED-001",
            "HOLD-V178-WEBHOOK-CAP" => "WEBHOOK-BODY-CAP-1MIB-001",
            "HOLD-V178-VAULT-EXPORT" => "VAULT-PLAINTEXT-EXPORT-REDACTION-001",
            "HOLD-V178-CRYPTO-CONFIRM" => "CRYPTO-CONFIRM-OWNERSHIP-BOUND-001",
            "HOLD-V178-SIM-AUC-BLEND" => "SIM-EXPERIMENT-NO-TARGET-BLEND-001",
            "HOLD-V179-WORKTREE-FP" => "AUTOCODE-WORKTREE-REL-FP-AND-BIN-TARGET-TEST-R154-001",
            "HOLD-V179-POSTHOG-SYNC" => "SRV-POSTHOG-PHC-PHX-PROJECT-SYNC-AND-ENV-COMMENT-R154-002",
            "HOLD-V179-STAGEA-CALENDAR" => "AGT-STAGEA-CALENDAR-ID-AND-TRANSITIVE-DEDUP-R154-003",
            "HOLD-V179-STEWARD-EOD" => {
                "AGT-STEWARD-NO-ALWAYSON-OVERLAP-AND-STABLE-EOD-HASH-R154-004"
            }
            "HOLD-V179-BRAND-SURVIVOR" => "AGT-DOMAINLESS-BRAND-SURVIVOR-PRIORITY-R154-005",
            "HOLD-V180-AXUM-CONNECT-INFO" => "AXUM-CONNECT-INFO-RATE-LIMIT-001",
            "HOLD-V180-NATIVE-HEALTH-IDEM" => "PROTECTED-ROUTER-IDEMPOTENCY-AUTH-ORDER-001",
            "HOLD-V180-STRIPE-DEAUTH" => "STRIPE-CONNECT-DEAUTH-REVOCATION-001",
            "HOLD-V180-BROWSER-SESSION" => "BROWSER-VAULT-SESSION-USER-BIND-001",
            "HOLD-V180-SQLD-SPLIT" => "SHARED-WIRING-SQLD-SPLIT-FAILCLOSED-001",
            "HOLD-V180-SIM-SEED" => "SIM-EXPERIMENT-SEEDED-AND-COHORT-HONESTY-001",
            "HOLD-W51-CHASSIS-LOOPBACK-PII" => "AI-CHASSIS-LOOPBACK-PII-001",
            "HOLD-W51-ADMIN-IMAP" => "MAIL-ADMIN-PRIVILEGE-SEPARATION-001",
            "HOLD-W51-WATERFALL" => "AI-WATERFALL-LOCAL-FIRST-001",
            "HOLD-W51-SIGV4" => "SRV-MULTICLOUD-SIGV4-PARITY-001",
            "HOLD-W51-DRIVE-XATTR" => "SRV-DRIVE-STORAGE-HEALTHY-MEDIA-001",
            "HOLD-V181-HOST-POLLUTION" => "CLEAN-SEP-NO-NESTED-HOST-PATH-POLLUTION-R155-001",
            "HOLD-V181-SECRETARY-DSN" => {
                "AGT-SECRETARY-VERIFIED-DSN-SUPPRESSION-AND-NO-OTP-EXPUNGE-R155-002"
            }
            "HOLD-V181-CANARY-AUTH" => "AGT-CANARY-AUTH-POSTHOG-TTL-AND-NO-DEAD-GPU-RENT-R155-003",
            "HOLD-V181-FTS5-ESCAPE" => "AGT-FTS5-BM25-QUOTED-QUERY-AND-ROLE-RAG-R155-004",
            "HOLD-V181-ZAPLIT-POSTHOG" => {
                "WEB-ZAPLIT-TISM-FIRST-PARTY-POSTHOG-RUNTIME-META-R155-005"
            }
            "HOLD-V182-CSP3-NO-EVAL" => "AGT-REDTEAM-W3C-CSP3-NO-SITE-UNSAFE-EVAL-R156-001",
            "HOLD-V182-AUTOCODE-DISC" => {
                "AUTOCODE-BACKLOG-SKIP-UNMEASURED-DISC-AND-PROTECTED-R156-002"
            }
            "HOLD-V182-FTS5-SEED" => "AGT-FTS5-TRACE-LIST-AND-ATTESTED-SEED-R156-003",
            "HOLD-V182-TRACKER-NO-ANY" => "WEB-POSTHOG-TRACKER-TYPED-WINDOW-NO-ANY-R156-004",
            "HOLD-V183-MAIL-ADMIN-DMARC" => {
                "AGT-MAIL-AUDIT-ADMIN-ISOLATION-AND-RFC7489-DMARC-R157-001"
            }
            "HOLD-V183-KEYRING-PHC" => "AGT-KEYRING-POSTHOG-PHC-CANARY-BIJECTION-R157-002",
            "HOLD-V183-MAIL-PHISHING" => "AGT-MAIL-PHISHING-EDOCS-REVIEW-SCAM-FILTER-R157-003",
            "HOLD-V183-ERROR-BOUNDARY" => {
                "WEB-ZAPLIT-ERROR-BOUNDARY-POSTHOG-NO-DEAD-SENTRY-R157-004"
            }

            "HOLD-V182-RL-CONNECT-INFO" => "AXUM-RATE-LIMIT-CONNECT-INFO-002",
            "HOLD-V182-SWAPPED-AUTH-IDEM" => "AXUM-ROUTER-IDEMPOTENCY-CSRF-UPLOAD-ORDER-002",
            "HOLD-V182-WIRING-FACADE" => "WIRING-FACADE-ENCAPSULATION-002",
            "HOLD-V182-STRIPE-REVOKED" => "STRIPE-CONNECT-REVOCATION-AND-UUID-AUTH-002",
            "HOLD-V182-BROWSER-CLOSE" => "BROWSER-DB-CLOSE-SINGLETON-SCRUB-002",
            "HOLD-V182-SIM-DEAD-EST" => "SIM-CORE-LIVE-ESTIMATOR-AND-BTREEMAP-002",
            "HOLD-V183-TURSO-LOOSE-SEG" => "TURSO-SYNC-CANONICAL-PIPELINE-PATH-002",
            "HOLD-V183-NESTED-IDEM" => "NESTED-AUTH-ROUTER-IDEMPOTENCY-002",
            "HOLD-V183-PAYMENT-SQL" => "PAYMENT-STATE-MACHINE-SQL-AND-3DS-002",
            "HOLD-V183-CAR-NULL" => "CLIENT-VAULT-CAR-NULL-AND-BACKUP-OWNER-002",
            "HOLD-V183-SIM-STEP-P" => "SIM-CONTINUOUS-T-PVALUE-AND-EMPIRICAL-SEM-002",
            "HOLD-V184-SMART-IP-RL" => "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002",
            "HOLD-V184-HASH-BOLA" => "BLOCKCHAIN-HASH-BOLA-AND-TRUSTED-PROXY-IP-002",
            "HOLD-V184-TURSO-SRV-PIPELINE" => {
                "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002"
            }
            "HOLD-V184-SIM-BUCKET-T" => "SIM-T-CRIT-SSOT-AND-FINITE-ICC-FSTAT-002",
            "HOLD-V184-SIM-ADAPTER-BLEED" => {
                "CLEAN-SEP-TURSO-SERVER-PIPELINE-AND-SIM-ADAPTER-WALL-002"
            }
            "HOLD-W52-PRO-SSD-RO" => "SRV-PRO-SSD-FORENSIC-RO-GATE-001",
            "HOLD-W52-USB-PARITY" => "SRV-USB-VERIFY-PARITY-001",
            "HOLD-W52-CUDA-LIB" => "SRV-CUDA-MMAP-AND-ISOLATED-LIB-001",
            "HOLD-W52-SYS1-OMP" | "HOLD-W52-SYS1-SCHEMA" => "SRV-SYSTEMONE-SLOTS-AND-OMP-BOUND-001",
            "HOLD-W52-PALLETS-CFG" => "AIS-FEATURE-CFG-ISOLATION-001",
            "HOLD-W52-CONVERGE-APPEND" => "AIS-CONVERGE-DEDUP-IDEMPOTENT-001",
            "HOLD-W52-AUTOCODE-V0" => "AI-AUTOCODE-SCOPED-V0-AND-PORTFOLIO-001",
            "HOLD-W52-LEAN-TIER" => "LEAN-RUST-ENUM-COUPLING-001",
            "HOLD-V185-POM-TAUTOLOGY" => "POM-VALIDATOR-ANTI-TAUTOLOGY-002",
            "HOLD-V185-PROTECTED-AUTH" => "PROTECTED-AUTH-FAIL-CLOSED-AND-RFC6265-002",
            "HOLD-V185-BILLING-8STATE" => "BILLING-INVOICE-8STATE-AND-CRM-IAM-002",
            "HOLD-V185-GOOGLE-AUTH-IAM" => "BILLING-INVOICE-8STATE-AND-CRM-IAM-002",
            "HOLD-V186-EXP-PHARM" => "EXPERIMENT-EXTRACTOR-HONESTY-AND-BTREEMAP-001",
            "HOLD-V186-PORTAL-LOGIN" => "PROTECTED-PORTAL-ROUTE-TABLE-AND-UPSTASH-PIPELINE-001",
            "HOLD-V186-PAYMENT-STATS" => "PAYMENT-8STATE-CONSERVATION-AND-I64-CENTS-001",
            "HOLD-V186-CRM-OAUTH" => "CRM-OAUTH-TOKEN-CACHE-VALIDATION-001",
            "HOLD-W53-MCP-BIJECTION" => "AIS-MCP-TOOL-BIJECTION-001",
            "HOLD-W53-8REPO-MIRROR" => "CLEAN-SEP-PORTFOLIO-8REPO-001",
            "HOLD-W53-DEPLOY-PROV" => "SRV-DEPLOY-PROVENANCE-TOTALITY-001",
            "HOLD-W53-ETC-SSOT" => "SRV-ETC-SSOT-FALLBACK-001",
            "HOLD-W53-CGROUP-MEM" => "SRV-CGROUP-SWAPLESS-HIERARCHY-008",
            "HOLD-W53-AWS-WIRE" => "SRV-AWS-WIRE-PROTOCOL-001",
            "HOLD-W53-TELEMETRY-RC" => "SRV-PORTFOLIO-VERIFY-PARITY-001",
            "HOLD-W53-LEAN-AXIOMS" => "FORMAL-LAKE-AXIOM-COUPLING-002",
            "HOLD-W53-AUTO-HASH" => "AUTO-HARNESS-CLOSURE-003",
            "HOLD-V187-SAML-CRYPTO" => "SAML-TS-CRYPTO-SIG-AND-XSW-001",
            "HOLD-V187-DIRECT-REFUND" => "PAYMENT-DIRECT-REFUND-CONTRA-ROW-AND-FEE-001",
            "HOLD-V187-CRM-CORP" => "CRM-PATH-ENCODE-AND-BILLING-REDACT-001",
            "HOLD-V187-SIM-UNIT-SD" => "SIM-EFFECT-SIZE-NO-UNIT-SD-AND-MOD3-001",
            "HOLD-V188-CNI-BRIDGE-RAW" => "AGT-CHASSIS-CNI-LOOPBACK-AND-SD-PROBE-R159-001",
            "HOLD-V188-EMBED-CANARY" => {
                "AGT-EMBED-ENDPOINT-IDEMPOTENT-AND-HERMETIC-CANARY-R159-002"
            }
            "HOLD-V188-VERTICAL-AUTO" => "AGT-APOLLO-CREDIT-POST-DEDUCT-AND-COHORT-R159-003",
            "HOLD-V188-CALC-WEBHOOK" => "AGT-CALC-CUSTOM-INPUTS-AND-DRAFT-DEDUP-R159-004",
            "HOLD-V188-MEDIA-PRESET" => "AGT-ARXIV-SINGLE-FLIGHT-3S-AND-MEDIA-PRESET-R159-005",
            "HOLD-V188-OCIS-NETPOL" => "SRV-OCIS-PERSISTENT-CONFIG-AND-DUAL-NETPOL-R159-007",
            "HOLD-V189-WEBHOOK-DELTA" => "WEBHOOK-REFUND-DELTA-AND-DISPUTE-PARITY-001",
            "HOLD-V189-CSRF-QUERY" => "CSRF-NO-QUERY-TOKEN-AND-ASYNC-TENANT-001",
            "HOLD-V189-CRM-OBJECT" => "CRM-TWENTY-OBJECT-ALLOWLIST-AND-ERROR-REDACT-001",
            "HOLD-V189-POWER-GROUPS" => "SIM-POWER-EFFECTIVE-GROUPS-AND-UNCLIPPED-SEARCH-001",
            "HOLD-V191-CARGO-CHECK-BIN" => "AUTOCODE-CARGO-CHECK-BIN-TARGET-PARTITION-R158-001",
            "HOLD-V191-CONVERGE-HOST-BLEED" => {
                "AIS-CONVERGE-REPO-SCOPED-TELEMETRY-AND-POSTHOG-HOST-R158-002"
            }
            "HOLD-V191-SRV-DEPLOY-SSOT" => {
                "SRV-DEPLOY-CANONICAL-REPO-SETPRIV-AND-MULTI-WEB-R158-003"
            }
            "HOLD-V191-MAIL-TOKEN-BURST" => "AGT-MAIL-TOKEN-BURST-BOTNET-FILTER-R158-004",
            "HOLD-V192-AUTOCODE-RG" => {
                "AUTOCODE-WORKTREE-FAILCLOSED-READ-AND-RG-TERMINATOR-R160-001"
            }
            "HOLD-V192-POSTHOG-VD" => "AGT-POSTHOG-VISITOR-DAY-UNTRUNCATED-FUNNEL-R160-002",
            "HOLD-V192-MAIL-TOPMOST" => "AGT-MAIL-RFC8601-TOPMOST-AUTHSERV-COMMENT-STRIP-R160-003",
            "HOLD-V192-SYS1-LOOPBACK" => "AGT-CHASSIS-LOOPBACK-EMBED-AND-SYSTEMONE-R160-004",
            "HOLD-V192-IMAP-SINGLE" => "AGT-IMAP-SINGLE-SESSION-DRAFT-DEDUP-APPEND-R160-005",
            "HOLD-V193-HSTS-HOST" => "WEB-HOST-PINNED-CSP-HSTS-AND-SCIM-001",
            "HOLD-V193-REFUND-CLOSE" => "WEBHOOK-POST-SETTLEMENT-REFUND-CLOSURE-001",
            "HOLD-V193-CRM-FIRMS" => "CRM-FIRMS-TREASURY-ODATA-AND-X-BOUNDS-001",
            "HOLD-V193-META-LINF" => "SIM-META-LINFINITY-HEDGES-HS-AND-CV-BOUNDS-001",
            "HOLD-V194-DRAFT-TERMINAL" => "AGT-SALES-DRAFT-TERMINAL-CLAIM-AND-PLACEHOLDER-R161-001",
            "HOLD-V194-AUTOCODE-GREP" => {
                "AUTOCODE-GPU-RETRY-NONORPHAN-TOOL-AND-GREP-FALLBACK-R161-002"
            }
            "HOLD-V194-AIS-CARGO-BIN" => "AIS-CLI-CARGO-BIN-PATH-RESOLUTION-R161-003",
            "HOLD-V195-BOLT-REFUND" => "BOLT-REFUND-REJECTION-AND-PAYMENT-REF-PARITY-001",
            "HOLD-V195-WEB-LEAK" => "WEB-FORM-NO-UPSTREAM-LEAK-AND-RETIRED-DOMAIN-001",
            "HOLD-V195-CRM-GAQL" => "CRM-GAQL-PATH-ALLOWLIST-AND-ERROR-BODY-REDACT-001",
            "HOLD-V195-SIM-TRIMFILL" => "SIM-TRIMFILL-DUVAL-TWEEDIE-VARSR-AND-FUNNEL-PARITY-001",
            "HOLD-V196-CAP-ROUTING" => "AUTOCODE-CAPABILITY-ROUTING-AND-STALL-ESCALATION-R162-001",
            "HOLD-V196-SEAT-TOTAL" => "AGT-SECRETARY-DRAFT-ENTITY-SEAT-TOTALITY-R162-002",
            "HOLD-V196-CLEAN-GIT" => "GIT-SUBPROCESS-CLEAN-ENV-ISOLATION-R162-003",
            "HOLD-V196-AUDIT-DIFF" => "AUTOCODE-AUDIT-UNIFIED-DIFF-AND-SINGLE-LEASE-JSON-R162-004",
            "HOLD-V196-MAIL-SENT" => "AGT-MAIL-RFC5322-SENT-PROVENANCE-FAKE-REPLY-R162-005",
            "HOLD-V196-SQLITE-PERM" => "AGT-SQLITE-HARDENED-PRAGMA-AND-PERM-PARITY-R162-006",
            "HOLD-V197-REDIS-ZADD" => "WEB-REDIS-RATELIMIT-ATOMIC-EVAL-AND-TOKEN-GUARD-001",
            "HOLD-V197-CAL-ROOM" => "CRM-CLOUDFN-ROOM-UUID-AND-WEBHOOK-REDACTION-001",
            "HOLD-V197-VOTE-READ" => "VOTE-API-READ-AUTH-PARITY-001",
            "HOLD-V197-SIM-R2" => "SIM-SCALE-EQUIVARIANT-R2-EXACT-NCF-AND-OUTLIER-IDX-001",
            "HOLD-V198-MEET-ORIGIN" => "MEET-AUTH-ORIGIN-AUTHORITY-AND-CSP-HSTS-R164-FC-001",
            "HOLD-V198-MEDIA-REPLAY" => "MEDIA-GATEWAY-PREAUTH-ADMISSION-AND-REPLAY-R164-FC-002",
            "HOLD-V198-TRANSCRIBE-KEY" => "MEET-TRANSCRIBE-HEADER-KEY-AND-ILIKE-EXACT-R164-FC-003",
            "HOLD-V198-WEB-UUID" => "WEB-PUBLIC-FORM-NO-CRM-UUID-LEAK-R164-FC-004",
            "HOLD-V198-SIM-TESTDIR" => "SIM-EXPERIMENT-QUICK-TEMPDIR-ISOLATION-R164-FC-005",
            "HOLD-V198-SIM-BCA" => "SIM-SCALE-EQUIVARIANT-STABILITY-SENSITIVITY-RUNNER-R164-FC-006",
            "HOLD-V199-RECEIPT-LEN" => "MEDIA-RECEIPT-KEY-PARITY-AND-LEN-PREFIXED-MAC-R165-FC-001",
            "HOLD-V199-CRM-SERVER" => "CRM-WEBHOOK-SERVER-SAFE-URL-AND-HEADERS-R165-FC-002",
            "HOLD-V199-TRANSCRIBER-UTF8" => {
                "MEET-TRANSCRIBER-UTF8-CHUNK-JIBRI-SLUG-AND-ILIKE-R165-FC-003"
            }
            "HOLD-V199-META-VARSCALE" => "SIM-META-SCALE-INVARIANT-WEIGHTS-AND-LL-R165-FC-004",
            "HOLD-V199-SOBOL-CI" => "SIM-MORRIS-SOBOL-CI-AND-CV-FOLD-EQUIVARIANCE-R165-FC-005",
            "HOLD-V200-FOUNDATION-CARGO" => "BND-FOUNDATION-ZERO-BLEED-AND-CUTOVER-R166-FC-001",
            "HOLD-V200-SQLD-URL" => "SQLD-ADAPTER-SAFE-NAMESPACE-AND-URL-R166-FC-002",
            "HOLD-V200-VOTE-STATE" => {
                "VOTE-WEBHOOK-STATE-AUTH-BOUNDED-STORE-AND-SSE-NOSTORE-R166-FC-003"
            }
            "HOLD-V200-SIM-META-AGG" | "HOLD-V200-FUNNEL-NAN" => {
                "SIM-CROSS-SCALE-CV-METRICS-AND-META-EQUIVARIANCE-R166-FC-004"
            }
            "HOLD-V201-TURSO-NS" => "TELEMETRY-PROXY-SSRF-AND-VAULT-NS-R167-FC-001",
            "HOLD-V201-REOWN-PIN" | "HOLD-V201-PAY-FEED" => {
                "WALLET-REOWN-PIN-AND-VAULT-KDF-BOUNDS-R167-FC-002"
            }
            "HOLD-V201-BRIDGE-MAIN" | "HOLD-V201-BRIDGE-QR" => {
                "TESTNET-BRIDGE-REDACT-TIMEOUT-AND-EQUILIBRATED-QR-R167-FC-003"
            }
            "HOLD-V201-RUNNER-R2" => "SIM-RUNNER-DECOUPLED-R2-AND-PEARSON-EQUIVARIANCE-R167-FC-004",
            "HOLD-V202-DISPUTE-WARN" | "HOLD-V202-PROV-REFUND" => {
                "PROTOCOL-SQLD-NAMESPACE-AND-DISPUTE-PARITY-R168-FC-001"
            }
            "HOLD-V202-CALC-SRI" | "HOLD-V202-HTMX-EVAL" => {
                "CSP-NO-DEAD-OPEN-CDN-HTMX-NOEVAL-AND-SRI-R168-FC-002"
            }
            "HOLD-V202-ECON-AIC" => "SIM-ECON-SOLOW-METRIC-SCALE-AIC-AND-R2-R168-FC-003",
            "HOLD-V202-MUSIC-ETA" | "HOLD-V202-ICC-DENOM" => {
                "SIM-ANOVA-TOTAL-VAR-ICC-PEARSON-SSOT-AND-EGGER-R168-FC-004"
            }
            "HOLD-W54-PCIE-ROOTPORT" => "SRV-PCIE-ROOTPORT-TOPOLOGY-INVARIANCE-001",
            "HOLD-W54-WLAN-IFACE" => "SRV-WLAN-DYNAMIC-IFACE-DISCOVERY-001",
            "HOLD-W54-GPU-RGB-SRAM" => "SRV-GPU-I2C-RGB-FLASH-WEAR-AND-HANDSHAKE-001",
            "HOLD-W54-PRO-SSD-MOUNT" => "SRV-PRO-SSD-MOUNT-GUARD-AND-SMART-PARITY-001",
            "HOLD-W54-RTX3060-UNHOLD" => "SRV-RTX3060-APT-HOLD-AND-POWERTUNE-PARITY-001",
            "HOLD-W54-SATA-ROOFLINE" => "AUTO-ROOFLINE-DYNAMIC-SATA-LINK-004",
            "HOLD-W55-STOCK-SPECS" => "SRV-STOCK-SPECS-HARDWARE-SSOT-001",
            "HOLD-W55-CUDA-FA-KV" => "SRV-CUDA-FA-SYMMETRIC-KV-AND-CACHE-RAM-001",
            "HOLD-W55-GOV-POOL" => "SRV-GPU-GOVERNOR-SINGLE-CARD-POOL-001",
            "HOLD-W55-SLA-PEUKERT" => "SRV-SLA-AMPERE-AND-PEUKERT-216WH-001",
            "HOLD-W55-STRESS-STRICT" => "SRV-STRESS-STRICT-CONCURRENT-GATE-001",
            "HOLD-W55-SQLITE-LOCK" => "SRV-SQLITE-FLOCK-FAILCLOSED-001",
            "HOLD-W56-ANON-RSS" => "SRV-CGROUP-ANON-RSS-RECLAIM-001",
            "HOLD-W56-WHISPER-T4" | "HOLD-W56-NVIDIA-470" => {
                "SRV-WHISPER-CPUSET-THREADS-AND-580-HOLD-001"
            }
            "HOLD-W56-PRO-SSD-BIND" | "HOLD-W56-PRO-SSD-RPO" => "SRV-PRO-SSD-BIND-AND-TRI-RPO-001",
            "HOLD-W56-HYDRATE-SEQ" => "SRV-HYDRATE-SQLD-BOUNDED-CONCURRENCY-001",
            "HOLD-W56-SYS1-30S" => "AGT-SYSTEMONE-CPU-BOUNDED-DEADLINE-001",
            "HOLD-W57-KEPLER-SSOT" | "HOLD-W57-AUTOCODE-RAID0" | "HOLD-W57-BETA-DROPIN" => {
                "SRV-SYSTEMD-SSOT-NO-KEPLER-OR-DROPIN-SHADOW-001"
            }
            "HOLD-W57-AGENT-DIST" => "SRV-AGENT-DEPLOY-LOOP-BIN-AND-CLEAN-DIST-001",
            "HOLD-W57-AUTOCODE-DIAG" => "AGT-AUTOCODE-QUARANTINE-DIAG-AND-DIRTY-PREFLIGHT-001",
            "HOLD-W57-HRANA-BATCH" => "AGT-HRANA-PIPELINE-BATCH-ANCHORS-001",
            "HOLD-W58-170W-TDP" | "HOLD-W58-MODELS-DRAFT" | "HOLD-W58-AIOPS-CPU" => {
                "SRV-RTX3060-170W-STOCK-TDP-AND-NO-DRAFT-MAX-001"
            }
            "HOLD-W58-AUDIO-WAKE" | "HOLD-W58-AUDIO-MODPROBE" => {
                "SRV-AUDIO-WAKE-PILOT-QUIET-HOURS-AND-NOPOP-001"
            }
            "HOLD-W58-DRSSD-VAULT" => "SRV-MODEL-VAULT-DUAL-SSD-AND-ARCHIVE-PARITY-001",
            "HOLD-V203-PI-CAPTURE" | "HOLD-V203-DP-CLIP" => {
                "DP-CLIP-STRICT-IEEE754-POST-NORM-R169-FC-001"
            }
            "HOLD-V203-XSS-BLOCK" | "HOLD-V203-SIM-SSE" => {
                "SEC-HEADER-XSS-ZERO-AND-SIM-PNA-SSE-R169-FC-002"
            }
            "HOLD-V203-POM-UNDERFLOW" => "SIM-REPORT-NONVACUOUS-CERT-AND-POM-SAT-R169-FC-003",
            "HOLD-V203-PM-RES" | "HOLD-V203-PM-AMM" => {
                "SIM-NEURAL-ENTROPY-ZERO-SUPPORT-AND-SCORING-FINITE-R169-FC-004"
            }
            "HOLD-W59-AMP-COLD-DRAIN" => "SRV-AMPERE-GOVERNOR-NO-KEPLER-COLD-DRAIN-001",
            "HOLD-W59-TUNING-SSOT" | "HOLD-W59-PARITY-MODELS" => {
                "SRV-BETA-DEPLOY-TUNING-AND-EARLYOOM-SSOT-001"
            }
            "HOLD-W59-STOCK-150W" | "HOLD-W59-KEPLER-BASE" => {
                "SRV-STOCK-SPECS-170W-AND-CUDA-BASELINES-001"
            }
            "HOLD-V204-APP-UNSAFE-EVAL" => "CSP-APP-NO-UNSAFE-EVAL-WASM-ONLY-R170-FC-001",
            "HOLD-V204-LOOKUP-PERMS" | "HOLD-V204-STAGE-BOLA" => {
                "API-KEY-SCOPE-SANDBOX-AND-STAGING-BOLA-R170-FC-002"
            }
            "HOLD-V204-OUTBOX-REFUND" | "HOLD-V204-SYNC-DISPUTE" => {
                "STRIPE-OUTBOX-SYNC-DISPUTE-AND-REFUND-SSOT-R170-FC-003"
            }
            "HOLD-V204-META-PI-DF1" | "HOLD-V204-FPMM-SHORT" => {
                "SIM-META-PI-DF-AND-FPMM-COMPLETE-SET-R170-FC-004"
            }
            "HOLD-W60-SABLIER-STEWARD" => "AGT-SABLIER-COLD-STEWARD-HYSTERESIS-001",
            "HOLD-W60-AIOPS-10G" | "HOLD-W60-LLAMA-5G" | "HOLD-W60-CONTROLPLANE-SWAP" => {
                "SRV-AIOPS-12G-LLAMA-7G-AND-CONTROLPLANE-NOSWAP-001"
            }
            "HOLD-W60-NIC-AUTONEG"
            | "HOLD-W60-PODLOG-PRUNE"
            | "HOLD-W60-PG-VACUUM"
            | "HOLD-W60-LIBSQL-CPU" => "SRV-NIC-PAUSE-AUTONEG-OFF-AND-PODLOG-PRUNE-001",
            "HOLD-W61-ZERO-EDIT" | "HOLD-W61-TIMER-30S" => {
                "AGT-AUTOCODE-ZERO-EDIT-ESCALATE-AND-QUARANTINE-001"
            }
            "HOLD-W61-ZAPLIT-QUOTA" => "SRV-K8S-FIVE-NS-QUOTA-SURGE-HEADROOM-001",
            "HOLD-W61-PARENT-RA" | "HOLD-W61-RETIRED-VU" | "HOLD-W61-DRSSD-SATA2" => {
                "SRV-STOCK-SPECS-SYSFS-PARENT-QUEUE-AND-NO-VULKAN-PROC-001"
            }
            "HOLD-W62-PREAMBLE-AGT" | "HOLD-W62-PREAMBLE-GSD" | "HOLD-W62-LEDGER" => {
                "CLEAN-SEP-NO-DUAL-KEPLER-PREAMBLE-OR-LEDGER-001"
            }
            "HOLD-W62-SAT-CPU3"
            | "HOLD-W62-ENT-AUTOVAC"
            | "HOLD-W62-PENDING-GRACE"
            | "HOLD-W62-DEPS-PRUNE" => "SRV-SAT-CPU-5-ENTITY-AUTOVAC-AND-PENDING-GRACE-001",
            "HOLD-W62-AUTOCODE-8TURN" | "HOLD-W62-COLD-TASKS" => {
                "AGT-AUTOCODE-8TURN-WATERFALL-AND-COLD-TASKS-ONLY-WAKE-001"
            }
            "HOLD-W63-MODELS-NOMMAP" | "HOLD-W63-AUTOCODE-HYBRID" => {
                "SRV-MODELS-MMAP-AND-AUTOCODE-LOCAL-FIRST-001"
            }
            "HOLD-W63-CLAMP-2048"
            | "HOLD-W63-MAC-NO-IDLE"
            | "HOLD-W63-WATERFALL-C5"
            | "HOLD-W63-KEPLER-SIM"
            | "HOLD-W63-NO-INACT-GATE" => "AGT-RTX3060-OUTPUT-AND-IDLE-GATE-001",
            "HOLD-W64-SLEEP-90" | "HOLD-W64-AGENT-DEPLOY-ROOT" => {
                "SRV-BURST-NO-SLEEP-RELOAD-CRASH-AND-PRO-SSD-TARGET-001"
            }
            "HOLD-W64-NO-SELF-JAIL" => "AGT-AUTOCODE-SELF-MOD-AND-EVALUATOR-JAIL-001",
            "HOLD-W64-INDEX-POISON" | "HOLD-W64-NO-PTY-GATE" => {
                "AGT-NO-GIT-INDEX-SELF-POISON-AND-PTY-QUIESCENCE-001"
            }
            "HOLD-W64-ATTEMPT2-ABORT" | "HOLD-W64-FALLBACK-TASK" | "HOLD-W64-NO-LAKE-HOOK" => {
                "AGT-WATERFALL-5ATTEMPT-UNLOAD-YIELD-AND-WIP-ROTATION-001"
            }
            "HOLD-W65-MOE-NO-CPUMOE" | "HOLD-W65-DOCKER-VOL-PRUNE" => {
                "SRV-MOE-CPUMOE-FLASH-ATTN-AND-SAFE-DOCKER-PRUNE-001"
            }
            "HOLD-W65-PARTIAL-JAIL" | "HOLD-W65-DROP-NO-BRANCH-GC" => {
                "AGT-WHOLE-CRATE-LOOP-HARNESS-JAIL-AND-BRANCH-GC-001"
            }
            "HOLD-W65-SLA-AGE-DRIFT" | "HOLD-W65-SUPPORT-HASH-CLOBBER" => {
                "AGT-EOD-EMAIL-STABLE-HASH-AND-CACHED-TRIAGE-001"
            }
            "HOLD-W65-TEST-HEAD-1000" | "HOLD-W65-MAIN-NO-GH-WIP" => {
                "AGT-SINGLE-PASS-TEST-TAIL-AND-GH-WIP-STAMP-001"
            }
            "HOLD-W66-BETA-NO-LLD" | "HOLD-W66-IMAGE-GC-UNPROTECTED" => {
                "SRV-PROM-UPS-750W-BETA-PRO-SSD-AND-SAFE-IMAGE-GC-001"
            }
            "HOLD-W66-AMPERE-UNPINNED" => "AGT-AMPERE-PIN-1000W-AND-NO-RETIRED-SPEC-001",
            "HOLD-W66-CARGO-NO-MEMO" | "HOLD-W66-TEST-NO-LLD" => {
                "AGT-FAST-CARGO-LLD-MEMO-AND-LIB-PARTITION-001"
            }
            "HOLD-W66-MAC-IDLE-NOAUTH" => "AGT-MAC-IDLE-SERVE-BEARER-CT-AUTH-001",
            "HOLD-W67-LOCKFILE-EXISTS" => "SRV-NO-LOCKFILE-EXISTS-LIVENESS-001",
            "HOLD-W67-SELF-DEPLOY-ROOT" | "HOLD-W67-AIS-PROMOTE-ROOT" => {
                "SRV-ALL-DEPLOYS-PRO-SSD-CARGO-TARGET-001"
            }
            "HOLD-W67-MODELS-SLEEP-45"
            | "HOLD-W67-SYSTEMONE-NO-POLL0"
            | "HOLD-W67-GEMINI-NO-RAM-GATE" => "SRV-MOE-NO-SPEC-BATCH-POLL0-AND-SLICE-MEM-FIT-001",
            "HOLD-W67-IMAGE-NO-DIGESTS" => "SRV-SABLIER-DIGEST-AND-TAG-SAFE-GC-001",
            "HOLD-W67-PAM-NO-UID0" => "SRV-PAM-SSHD-ANCESTOR-AND-UID0-PARITY-001",
            "HOLD-W67-SUPPORT-NO-S1-CACHE" | "HOLD-W67-AUTOCODE-DIRTY-CARRYOVER" => {
                "AGT-SYSTEMONE-CACHE-CLEAN-RESET-AND-WATERFALL-BUDGET-001"
            }
            "HOLD-W68-AUTOCODE-2700S"
            | "HOLD-W68-GSD-NO-UNLOAD"
            | "HOLD-W68-INFERENCE-NO-UNLOAD" => {
                "SRV-BURST-UNIVERSAL-UNLOAD-AND-POST-DR-STEWARD-001"
            }
            "HOLD-W68-MORNING-SLA-NA" | "HOLD-W68-RESEARCH-RAW-HASH" => {
                "AGT-DETERMINISTIC-RESEARCH-DIGEST-AND-ZERO-EDIT-ESCALATE-001"
            }
            "HOLD-W69-GEMINI-MAC-STATE" => "SRV-AUTOCODE-FRESHCREDIT-SLICE-AND-MAC-GATE-001",
            "HOLD-W69-SINGLE-LEAD-APOLLO-GATE" | "HOLD-W69-BOT-STAGEA" => {
                "AGT-CRM-SINGLE-LEAD-FREE-FIRST-APOLLO-GATE-001"
            }
            "HOLD-W69-ROI-BARE-COST" => "AGT-ROI-CALCULATOR-NUMERIC-URL-PARITY-001",
            "HOLD-W69-INBOX-NUDGE-ARROW" => "AGT-SECRETARY-DAILY-CAP-AND-PLAIN-PROSE-001",
            "HOLD-V205-SIM-PROXY-NO-KEY" => "SIM-PLUGGABLE-PROXY-AND-SSE-AUTH-R171-FC-001",
            "HOLD-V205-GEMINI-QUERY" => {
                "SATELLITE-GEMINI-HEADER-POSTHOG-AND-VAULT-LOOKUP-R171-FC-002"
            }
            "HOLD-V205-PILOT-K25" => "PILOT-CALIBRATION-K25-AND-P2P-MONETIZATION-R171-FC-003",
            "HOLD-V205-SHRED-TOMBSTONE" => "PERF-VAULT-SHRED-TOMBSTONE-AND-PINNED-POOL-R171-FC-004",
            "HOLD-V206-PROXY-RBAC" => "SIM-PROXY-BOUNDARY-AND-VISUAL-TARGET-R172-FC-001",
            "HOLD-V206-DR-VERIFY-PAY" => "DATA-REQUEST-SETTLEMENT-EXPIRY-AND-GDPR-R172-FC-002",
            "HOLD-V206-DP-SIGNAL-CLIP" => "PILOT-DP-UNCLIPPED-MEAN-DIM5-AND-ATOMIC-ODO-R172-FC-003",
            "HOLD-V206-TOMBSTONE-WIPE" => "NATIVE-APPLINKS-ROUTING-AND-FIFO-TOMBSTONES-R172-FC-004",
            "HOLD-V207-CI-EXTRACTED-SIM" => {
                "CLEAN-SEPARATION-INFRA-CI-NO-EXTRACTED-SIM-R173-FC-001"
            }
            "HOLD-V207-DR-REPLAY-ESCROW" => {
                "DATA-REQUEST-SINGLE-USE-ESCROW-AND-COUNTERPARTY-R173-FC-002"
            }
            "HOLD-V207-DP-CANON-DIGEST" => {
                "PILOT-DP-NO-COUNT-ORACLE-AND-CANONICAL-DIGEST-R173-FC-003"
            }
            "HOLD-V207-WELLKNOWN-ENT" => {
                "NATIVE-WELL-KNOWN-PASSKEY-MULTICERT-AND-ENTITLEMENTS-R173-FC-004"
            }
            "HOLD-V208-MOD-PROXY-RBAC" => {
                "SIM-MODULE-PROXY-MUTATING-RBAC-AND-RFC9110-CONN-R174-FC-001"
            }
            "HOLD-V208-DP-GET-SPEND" => {
                "PILOT-DP-SAFE-GET-COOLDOWN-AND-CANON-WITHDRAWAL-R174-FC-002"
            }
            "HOLD-V208-DR-BOGUS-SHARE" => "DATA-REQUEST-HASHED-SHARE-VERIFY-AND-EXPIRY-R174-FC-003",
            "HOLD-V208-PERF-P2P-LOCK" => {
                "PERF-SCHEMA-MEMO-SHRED-CACHE-DNS-CANON-AND-P2P-POLL-R174-FC-004"
            }
            "HOLD-V209-PILOT-ABS-BIAS" => "PILOT-UNBIASED-DP-PRIORS-AND-SHRUNK-Z-R175-FC-001",
            "HOLD-V209-CRED-BOLA-DEL" => "PROVIDER-CRED-OWNER-BOLA-AND-DID-HASH-R175-FC-002",
            "HOLD-V209-SIM-OFFLINE" => "SIM-MODULE-TELEMETRY-EVAL-AND-DEPLOY-R175-FC-003",
            "HOLD-V209-PERF-BOUNDS" => "ANDROID-HEALTH-HISTORY-AND-PERF-BOUNDS-R175-FC-004",
            "HOLD-V210-CONN-CLONE" => "SQLITE-CONN-EXCLUSIVE-LEASE-R176-FC-001",
            "HOLD-V210-AUDIT-DROP" => "BOUNDED-ASYNC-AND-NON-DROPPING-AUDIT-R176-FC-002",
            "HOLD-V210-SHRED-LOOP" => "BATCH-SHRED-CHECK-NO-NEGATIVE-CACHE-R176-FC-003",
            "HOLD-V210-SIM-VEC-REM0" => "SIM-AUTO-WAKE-AND-BOUNDED-STORES-R176-FC-004",
            "HOLD-V211-SIM-MANIFEST" => {
                "CLEAN-SEP-STANDALONE-SIM-MANIFEST-AND-WORKSPACE-R177-FC-001"
            }
            "HOLD-V211-AUDIT-DEADLOCK" => {
                "AUDIT-CHAIN-ATOMIC-IMMEDIATE-AND-NO-NESTED-POOL-R177-FC-002"
            }
            "HOLD-V211-OUTBOX-LEASE" => "OUTBOX-SPLIT-LEASE-AND-BOUNDED-FANOUT-R177-FC-003",
            "HOLD-V211-MCP-CHUNK" => "MCP-COHORT-BIND-CHUNK-AND-SIM-VECDEQUE-STORES-R177-FC-004",
            "HOLD-V212-ZK-UNWRAP" => "ZK-DID-CUSTODY-NO-SERVER-UNWRAP-R178-FC-001",
            "HOLD-V212-CRUD-ANCHOR" => "CRUD-DELETE-AND-SYNC-BLOCKCHAIN-ANCHOR-R178-FC-002",
            "HOLD-V212-PROVIDER-API" => "PROVIDER-API-MODELS-WORKFLOWS-BOLA-R178-FC-003",
            "HOLD-V212-ARCHIVE-BP" => "BOUNDED-ARCHIVE-INDEXER-AND-POOLED-VAULT-CONN-R178-FC-004",
            "HOLD-V213-SYNC-BATCH" => {
                "BROWSER-SYNC-BATCH-VIA-PROXY-NO-DIRECT-HRANA-WRITE-R179-FC-001"
            }
            "HOLD-V213-IDB-ZK" => "ZK-DID-CUSTODY-INDEXEDDB-FALLBACK-PARITY-R179-FC-002",
            "HOLD-V213-PRE-SEM" => "ARCHIVE-PRE-SEMAPHORE-STREAMING-BACKPRESSURE-R179-FC-003",
            "HOLD-V213-WAL-CAP" => "POOLED-IDEMPOTENCY-AND-NONBLOCKING-WAL-CAP-R179-FC-004",
            "HOLD-V213-CACHE-HASH" => {
                "OPENAPI-THREE-TARGET-PARITY-AND-SCANNER-CACHE-HASH-R179-FC-005"
            }
            "HOLD-V213-SHUTDOWN" => {
                "GRACEFUL-SHUTDOWN-SEALER-JOIN-AND-SNAPSHOT-COALESCE-R179-FC-006"
            }
            "HOLD-V214-FINALIZE-ZK" => "ZK-ENVELOPE-TABLE-AND-FINALIZE-GATE-R180-FC-001",
            "HOLD-V214-KEY-STATUS" => "KEY-STATUS-DID-ZK-BYOK-INDEPENDENT-R180-FC-002",
            "HOLD-V214-UI-LINEAL" => "UI-DID-SEAL-AND-COALESCED-LINEAL-ARCHIVE-R180-FC-003",
            "HOLD-V214-HEALTHKIT-CAP" => {
                "APPLE-FINANCEKIT-BOUNDED-HEALTHKIT-CHUNKED-OCR-R180-FC-004"
            }
            "HOLD-V214-ARC-CACHE" => "ARC-CACHE-BOUND-AND-KILT-NONCE-INDEX-R180-FC-005",
            "HOLD-V215-WORKSPACE-ISO" => "WORKSPACE-DEFAULT-MEMBERS-PRODUCT-ISOLATION-R181-FC-001",
            "HOLD-V215-DATAPLANE-ZK" => "WEB-ROUTES-SERVICE-LAYER-SQL-ENCAPSULATION-R181-FC-002",
            "HOLD-V215-PLAID-DID-ZK" => {
                "DID-ZK-OAUTH-STAGING-SEAL-AND-PLAID-TOKEN-ESCROW-R181-FC-003"
            }
            "HOLD-V215-O1-WATERMARK" => "PER-USER-ANTI-ROLLBACK-O1-WATERMARK-R181-FC-004",
            "HOLD-V215-CONN-CACHE-CAP" => {
                "INCREMENTAL-PUSH-CURSOR-AND-BOUNDED-CONN-ARCHIVE-R181-FC-005"
            }
            "HOLD-V216-LINEAL-REDACT" => {
                "GLOBAL-LINEAL-BACKUP-LISTENER-AND-ZK-LABEL-REDACT-R182-FC-001"
            }
            "HOLD-V216-FOUR-STEP" => {
                "GET-STARTED-FOUR-STEP-SOVEREIGN-FLOW-NO-PURGED-STAGED-GATE-R182-FC-002"
            }
            "HOLD-V216-AGENT-SOURCE" => {
                "AGENT-ACTIONS-FAB-WIRING-AND-CONNECT-CARD-SOURCE-VAR-R182-FC-003"
            }
            "HOLD-V216-ANDROID-SOON" => {
                "ANDROID-COMING-SOON-AND-OCR-DIGITAL-FILE-CONNECTORS-R182-FC-004"
            }
            "HOLD-V216-AGENT-INDEX" => {
                "BOUNDED-BACKUP-WORKER-WINDOW-AND-AGENT-CONFIRMATION-INDEX-R182-FC-005"
            }
            "HOLD-V217-HEALTH-ZK" => "APPLE-HEALTH-DID-ZK-NO-PLAINTEXT-CLOUD-MIRROR-R183-FC-001",
            "HOLD-V217-DID-KEYFILE" => {
                "DID-KEY-NO-PLAINTEXT-EXPORT-AND-RECOVERY-BRIDGE-R183-FC-002"
            }
            "HOLD-V217-CAS-RING" => {
                "DURABLE-DIRTY-LINEAL-BACKUP-BATCH-RESTORE-AND-CAS-RETENTION-R183-FC-003"
            }
            "HOLD-V217-CRUD-ANCHOR" => {
                "FULL-CRUD-BLOCKCHAIN-ANCHOR-AND-ZK-TOMBSTONE-CASCADE-R183-FC-004"
            }
            "HOLD-V217-WF-PARITY" => {
                "ZK-REPORT-MULTI-SOURCE-AND-WORKFLOW-VECTOR-PARITY-R183-FC-005"
            }
            "HOLD-V218-PULL-SEQ" => "SYMMETRIC-ZK-PULL-AND-PILOT-SCHEMA-PARITY-R184-FC-001",
            "HOLD-V218-BESPOKE-ZK" => "BESPOKE-FINALIZER-DID-ZK-BLINDNESS-R184-FC-002",
            "HOLD-V218-REPORT-TILES" => {
                "DID-ZK-REPORT-TILE-CLASSIFICATION-AND-VECTOR-PRINT-R184-FC-003"
            }
            "HOLD-V218-CAS-STRIPE" => "STRIPED-CAS-CHUNK-MANIFEST-AND-ABANDONED-GC-R184-FC-004",
            "HOLD-V218-TOKEN-CACHE" => "BOUNDED-OUTBOX-COMPACTION-AND-CACHED-TOKEN-R184-FC-005",
            "HOLD-V219-KEYSET-PULL" => "ZK-KEYSET-PULL-BOUNDED-PROXY-R185-FC-001",
            "HOLD-V219-IDB-LWW" => "IDB-BATCH-LWW-TOMBSTONE-COMPACT-R185-FC-002",
            "HOLD-V219-SCHEMA-DDL" => "PILOT-SCHEMA-DDL-CLOSURE-R185-FC-003",
            "HOLD-V219-EPHEMERAL-GC" => "EPHEMERAL-GC-CHUNKS-SIGNALING-SHARES-R185-FC-004",
            "HOLD-V219-POOLED-ARC" => "POOLED-HARDENED-ARC-AND-REPORT-CCN-R185-FC-005",
            "HOLD-V219-SWIFT-SPAN" => "AIS-SWIFT-KOTLIN-BRACE-SPAN-R185-FC-006",
            "HOLD-V220-PLAID-ZK" => "ASYNC-PLAID-OAUTH-DID-ZK-GATE-R186-FC-001",
            "HOLD-V220-REVERY-ZK" => "REVERY-AND-SCHEDULER-DID-ZK-BLINDNESS-R186-FC-002",
            "HOLD-V220-BROWSER-SKIP" => "BROWSER-ATTESTATION-SKIP-AND-GC-INDEXES-R186-FC-003",
            "HOLD-V220-BOUNDED-FANOUT" => "BOUNDED-FANOUT-AND-POOLED-SCHEDULER-R186-FC-004",
            "HOLD-V220-BLE-API33" => "MOBILE-BLE-API33-AND-BRIDGE-CCN-R186-FC-005",
            "HOLD-V221-X402-LEASE-DROP" => "X402-LEASE-DROP-AND-BROADCAST-LAG-R187-FC-001",
            "HOLD-V221-TTL-GC-INDEX" => "TTL-AND-DAEMON-COVERING-INDEXES-R187-FC-002",
            "HOLD-V221-SCHEDULER-POOL" => "SCHEDULER-FLEET-POOLED-AND-SPLIT-LEASE-R187-FC-003",
            "HOLD-V221-COHORT-FANOUT" => "COHORT-WORKFLOW-ENRICHMENT-BOUNDED-FANOUT-R187-FC-004",
            "HOLD-V221-SSE-CLOSE" => "BROWSER-SSE-AND-IOS-BATCH-VISION-GUARD-R187-FC-005",
            "HOLD-V222-IPBLOCK-TS" => "DB-R188-FC-001",
            "HOLD-V222-WEBHOOK-BYPASS" => "CONC-R188-FC-002",
            "HOLD-V222-UNBOUNDED-FANOUT" => "MEM-R188-FC-003",
            "HOLD-V222-VISION-FINALLY" => "MOB-R188-FC-004",
            "HOLD-V222-CONSENT-DDL" => "PERF-R188-FC-005",
            "HOLD-V223-WAL-CONN-PTR" => "CONC-R189-FC-002",
            "HOLD-V223-SCHEMA-SHADOW" => "DB-R189-FC-001",
            "HOLD-V223-WALLET-UNBOUNDED" => "MEM-R189-FC-003",
            "HOLD-V223-IOS-STRONG-MSG" => "MOB-R189-FC-004",
            "HOLD-V223-SCHEMA-EVOL-GATE" => "SEP-R189-FC-005",
            "HOLD-V224-COREMIDI-LOCK" => "MOB-R190-FC-001",
            "HOLD-V224-GDPR-CATALOG" => "DB-R190-FC-002",
            "HOLD-V224-HTTP-POOL" => "CONC-R190-FC-003",
            "HOLD-V224-JS-OBSERVER" => "WEB-R190-FC-004",
            "HOLD-V224-GDPR-EXPLAIN-GATE" => "SEP-R190-FC-005",
            "HOLD-V225-PARTIAL-PURGE" => "PRIV-R191-FC-001",
            "HOLD-V225-KEY-IMPORT" => "CRYPTO-R191-FC-002",
            "HOLD-V225-BACKUP-RACE" => "MEM-R191-FC-003",
            "HOLD-V225-HEALTH-ACT" => "MOB-R191-FC-004",
            "HOLD-V225-OFFER-BOLA" => "RBAC-R191-FC-005",
            "HOLD-V226-TTL-VECDEQUE" => "MEM-R192-FC-001",
            "HOLD-V226-DID-LOCKOUT" => "DID-ZK-R192-FC-002",
            "HOLD-V226-BULK-STORM" => "PRIV-R192-FC-003",
            "HOLD-V226-RECONNECT-STAMPEDE" => "CONC-R192-FC-004",
            "HOLD-V226-IOS-DEBUG-ENT" => "MOB-R192-FC-005",
            "HOLD-R193-FC-SSRF-DEQUE" => "MEM-R193-FC-001",
            "HOLD-R193-FC-POOL-BYPASS" => "CONC-R193-FC-002",
            "HOLD-R193-FC-IDB-FULLPULL" => "SYNC-R193-FC-003",
            "HOLD-R193-FC-VEC-BLIND" => "PRIV-R193-FC-004",
            "HOLD-R193-FC-CAL-BIAS" => "STAT-R193-FC-005",
            "HOLD-R193-FC-HOMEKIT-LOCK" => "MOB-R193-FC-006",
            "HOLD-R193-FC-PLAID-LISTENER" => "WEB-R193-FC-007",
            "HOLD-R193-FC-SIGNALING-CAP" => "MEM-R193-FC-008",
            "HOLD-R194-FC-IDB-BATCHPULL" => "SYNC-R194-FC-005",
            "HOLD-R194-FC-SAML-EVICT" => "AUTH-R194-FC-006",
            "HOLD-R194-FC-SESSION-UNBOUNDED" => "AUTH-R194-FC-006",
            "HOLD-R194-FC-VSEARCH-ZK" => "PRIV-R194-FC-007",
            "HOLD-R194-FC-DSAR-ZK" => "PRIV-R194-FC-007",
            "HOLD-R194-FC-PUSH-DDL" => "PRIV-R194-FC-007",
            "HOLD-R194-FC-UNPOOLED-MFA" => "POOL-R194-FC-008",
            "HOLD-R194-FC-NOMT-SPAWN" => "POOL-R194-FC-008",
            "HOLD-R195-FC-BLEED-SERIAL" | "HOLD-R195-FC-GRAPH-SERIAL" => "AIS-R195-FC-003",
            "HOLD-R195-FC-WEBAUTHN-DDL" | "HOLD-R195-FC-WEBAUTHN-SORT" => "WEBAUTHN-R195-FC-004",
            "HOLD-R195-FC-BESSEL-N" | "HOLD-R195-FC-HK-RANDID" => "STAT-R195-FC-005",
            "HOLD-R195-FC-SETTLE-ZK" => "DID-ZK-R195-FC-006",
            "HOLD-R195-FC-LOB-UNPOOLED" | "HOLD-R195-FC-NUKE-BYPASS" => "POOL-R195-FC-007",
            "HOLD-R196-FC-REPORT-LEAK" | "HOLD-R196-FC-GTT-UNBLIND" => "DID-ZK-R196-FC-001",
            "HOLD-R196-FC-PLAID-TOMBSTONE" | "HOLD-R196-FC-ANCHOR-CAP" => "ANCHOR-R196-FC-002",
            "HOLD-R196-FC-AGENT-LOOP" | "HOLD-R196-FC-LOCAL-PROBE" => "AGENT-R196-FC-003",
            "HOLD-R196-FC-SHARE-B64" | "HOLD-R196-FC-APPLY-SSN" | "HOLD-R196-FC-APPLY-HTML" => {
                "WEB-R196-FC-004"
            }
            "HOLD-R197-FC-MORPHO-GQL" | "HOLD-R197-FC-MORPHO-TX" => "MORPHO-R197-FC-001",
            "HOLD-R197-FC-ZK-SEARCH" => "DID-ZK-R197-FC-002",
            "HOLD-R197-FC-SETTLE-DDL" | "HOLD-R197-FC-DP-3MAP" | "HOLD-R197-FC-INFLIGHT-CAP" => {
                "PRESSURE-R197-FC-003"
            }
            "HOLD-R197-FC-JS-B64" => "WEB-R197-FC-004",
            "HOLD-R198-FC-IDEM-CAS" | "HOLD-R198-FC-INFLIGHT-CAP" => "IDEM-CAS-R198-FC-001",
            "HOLD-R198-FC-AAVE-MAINNET"
            | "HOLD-R198-FC-PLAID-BATCH"
            | "HOLD-R198-FC-FLYWHEEL-MORPHO" => "BATCH-DEFI-R198-FC-002",
            "HOLD-R198-FC-BLE-FINALLY" => "MOB-BLE-GPS-R198-FC-003",
            "HOLD-R199-FC-POOL-SPLIT" => "POOL-SPLIT-LEASE-R199-FC-001",
            "HOLD-R199-FC-VAULT-BATCH" => "VAULT-BATCH-AND-INGEST-MEMO-R199-FC-002",
            "HOLD-R199-FC-MORPHO-OUTCOMES" => "MORPHO-WEB-OUTCOME-AND-ENCAP-R199-FC-003",
            "HOLD-R199-FC-IOS-BLE" => "MOB-IOS-BLE-GPS-R199-FC-004",
            "HOLD-R200-FC-REVOKE-SPLIT" => "POOL-SPLIT-PROVISION-R200-FC-001",
            "HOLD-R200-FC-DP-POISON" => "DP-ABSORB-POISON-R200-FC-002",
            "HOLD-R200-FC-SSO-MEMO" => "PERF-MEMO-CACHE-R200-FC-003",
            "HOLD-R200-FC-PLAID-POPUP" => "MOB-CANCEL-R200-FC-004",
            "HOLD-R201-FC-DP-ZERO-ROUND" => "DP-ZERO-ROUND-AMNESIA-R201-FC-001",
            "HOLD-R201-FC-PUSH-FANOUT" => "POOL-PUSH-FANOUT-R201-FC-002",
            "HOLD-R201-FC-IDB-BATCH" => "IDB-BATCH-TX-R201-FC-003",
            "HOLD-R201-FC-IOS-BOOKS" => "MOB-LIFECYCLE-R201-FC-004",
            "HOLD-R202-FC-MCP-X402-MASK" => "MCP-X402-MASK-ZERO-MASTER-SCAN-R202-FC-001",
            "HOLD-R202-FC-UCP-FANOUT" => "DEFI-UCP-BOUNDED-FANOUT-DECIMALS-R202-FC-002",
            "HOLD-R202-FC-OAUTH-POPUP" => "WEB-IDB-KEY-LATCH-AND-OAUTH-POPUP-R202-FC-003",
            "HOLD-R202-FC-COG-CLAMP" => "STAT-AND-IOS-HEALTH-CANCEL-R202-FC-004",
            "HOLD-R203-FC-AAVE-ABI" => "DEFI-AAVE-ABI-WORD5-AND-ARC-POOLED-R203-FC-001",
            "HOLD-R203-FC-DP-BATCH-KEYS" => "DATA-PLANE-BATCH-VAULT-KEYS-AND-SWEEP-TX-R203-FC-002",
            "HOLD-R203-FC-SSO-CAP" => "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            "HOLD-R203-FC-IDB-FOREIGN" => "PHYSIO-DEFAULT-HEAL-AND-IDB-FOREIGN-BATCH-R203-FC-004",
            "HOLD-R203-FC-IOS-LOC-AUTH" => "MOB-IOS-LOCATION-AUTH-CANCEL-R203-FC-005",
            "HOLD-R203-FC-ARC-POOL" => "DEFI-AAVE-ABI-WORD5-AND-ARC-POOLED-R203-FC-001",
            "HOLD-R203-FC-DP-NPLUS1" => "DATA-PLANE-BATCH-VAULT-KEYS-AND-SWEEP-TX-R203-FC-002",
            "HOLD-R203-FC-COST-DEDUP" => "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            "HOLD-R203-FC-PHYSIO-HEAL" => "PHYSIO-DEFAULT-HEAL-AND-IDB-FOREIGN-BATCH-R203-FC-004",
            "HOLD-R203-FC-BOUNDED-FANOUT" => "COST-COHORT-DEDUP-BOUNDED-FANOUT-AND-SSO-R203-FC-003",
            "HOLD-R204-FC-OPFS-KEY-SCOPE" => "WEB-OPFS-KEY-USER-SCOPE-AND-SINGLEFLIGHT-R204-FC-001",
            "HOLD-R204-FC-P2P-BATCH" => "P2P-SIGNAL-AND-WEBHOOK-BATCH-PERSIST-R204-FC-002",
            "HOLD-R204-FC-SLA-SQL" => "SCHED-SLA-SQL-DEADLINE-AND-DDL-MEMO-R204-FC-003",
            "HOLD-R204-FC-PILOT-PERM" => {
                "STAT-PILOT-PERMUTATION-INVARIANT-AND-DETAIL-O1-R204-FC-004"
            }
            "HOLD-R204-FC-IOS-BRIDGE-OAUTH" => "MOB-IOS-BRIDGE-OAUTH-PLAID-CANCEL-R204-FC-005",
            "HOLD-R205-FC-SYNC-CADENCE" => "SYNC-ORCHESTRATOR-CADENCE-AND-BATCH-R205-FC-001",
            "HOLD-R205-FC-WH-MULTIROW" => "WEBHOOK-MULTIROW-RETURNING-BATCH-R205-FC-002",
            "HOLD-R205-FC-SCHED-DT" => "SCHED-SARGABLE-DATETIME-AND-ACTIVE-REVOCATION-R205-FC-003",
            "HOLD-R205-FC-STAGING-PUB" => "STAGING-BATCH-PUBLICATIONS-TX-R205-FC-004",
            "HOLD-R205-FC-DP-NAN" => "SCORE-DP-FINITE-AND-IOS-CAMERA-QUEUE-R205-FC-005",
            "HOLD-R206-FC-RISK-ID" => "AIS-WORKSPACE-ROOT-AND-STABLE-ID-R206-FC-001",
            "HOLD-R206-FC-PLAID-ACCTS" => "STAGING-PLAID-ATOMIC-ACCOUNTS-AND-PURGE-R206-FC-002",
            "HOLD-R206-FC-APIKEY-TOUCH" => "APIKEY-TOUCH-DEBOUNCE-AND-DATETIME-R206-FC-003",
            "HOLD-R206-FC-AB-LRU" => "MEM-BOUNDED-SSO-SCIM-DP-AND-ABTEST-R206-FC-004",
            "HOLD-R206-FC-APPS-DEDUP" => "CONSUMER-APPS-DEDUP-AND-ANDROID-VISION-SAFE-R206-FC-005",
            "HOLD-R207-FC-AGENTFS-TX" => "AGENTFS-CAUSAL-TX-AND-UNIFIED-CAP-R207-FC-001",
            "HOLD-R207-FC-TEAM-BATCH" => "PROVIDER-TEAM-BATCH-AND-SESSION-BULK-REVOKE-R207-FC-002",
            "HOLD-R207-FC-WF-PRELOAD" => "WORKFLOW-PRELOAD-AND-CONVEX-SCORING-WEIGHTS-R207-FC-003",
            "HOLD-R207-FC-WEATHER-MEAN" => {
                "ANDROID-WEATHER-MEAN-BOUND-AND-MUSIC-CURSOR-SAFE-R207-FC-004"
            }
            "HOLD-R207-FC-STAGE-PREFETCH" => {
                "BROWSER-FINALIZE-PREFETCH-AND-RATCHET-CEILING-R207-FC-005"
            }
            "HOLD-R208-FC-DP-POLICY" => {
                "DATA-PLANE-POLICY-BATCH-JSON-EACH-AND-FAILCLOSED-R208-FC-001"
            }
            "HOLD-R208-FC-HEALED-TX" => "REPORT-HEALED-BATCH-TX-AND-TEAM-ACTION-BATCH-R208-FC-002",
            "HOLD-R208-FC-BALLOT-LRU" => "GOV-BALLOT-LRU-AND-WALLET-REPO-BOUNDED-R208-FC-003",
            "HOLD-R208-FC-ADAPTER-DT" => "ADAPTERS-SARGABLE-DATETIME-EXPIRES-TOTALITY-R208-FC-004",
            "HOLD-R208-FC-HEALTH-MEAN" => {
                "ANDROID-HEALTH-MEAN-DECISION-FINITE-AND-JOURNAL-ZEROIZE-R208-FC-005"
            }
            "HOLD-R208-FC-WATERFALL-ML" => "AIS-WATERFALL-MULTILINE-CURSOR-ACCURACY-R208-FC-006",
            "HOLD-R209-FC-ARCHIVE-DROP" => "ARCHIVE-LOCK-DROP-AND-HEALTH-ANCHOR-CAP-R209-FC-001",
            "HOLD-R209-FC-CORR-BESSEL" => "CORRELATION-STATIONARY-SETTLED-BESSEL-DEDUP-R209-FC-002",
            "HOLD-R209-FC-DR-DT" => "DATA-REQUEST-X402-DATETIME-AND-TX-CLEANUP-R209-FC-003",
            "HOLD-R209-FC-VAULT-PRELOAD" => {
                "BROWSER-VAULT-INDEXER-PRELOAD-AND-FTS-TRIGGER-R209-FC-004"
            }
            "HOLD-R209-FC-VAULT-BACKUP" => "ANDROID-VAULT-BACKUP-CAP-MUTEX-ZEROIZE-R209-FC-005",
            "HOLD-R210-FC-PURGE-LOOP" => {
                "RETENTION-PURGE-JSON-EACH-AND-DATETIME-CUTOFF-R210-FC-001"
            }
            "HOLD-R210-FC-TEXT-EXPIRY" => "WORKSPACE-TEXT-EXPIRES-AT-DATETIME-TOTALITY-R210-FC-002",
            "HOLD-R210-FC-TEAM-STATS" => "PROVIDER-TEAM-STATS-SINGLE-QUERY-DISTINCT-R210-FC-003",
            "HOLD-R210-FC-AUDIT-LRU" => "AUDIT-TRACKER-LRU-AND-WEBHOOK-TERMINAL-EVICT-R210-FC-004",
            "HOLD-R210-FC-FINANCEKIT" => "IOS-FINANCEKIT-BOUNDED-WINDOW-AND-ASYNC-LET-R210-FC-005",
            "HOLD-R211-FC-SCHED-DT" => "SCHEDULER-SARGABLE-DATETIME-AND-COALESCE-SYNC-R211-FC-001",
            "HOLD-R211-FC-SCHED-IN" | "HOLD-R211-FC-TTL-ENV" => {
                "SCHEDULER-JSON-EACH-FK-USERID-AND-ENV-TTL-R211-FC-002"
            }
            "HOLD-R211-FC-REVERY-FAIR" => {
                "SCHEDULER-REVERY-FAIR-ROTATION-AND-BATCH-CUSTODY-R211-FC-003"
            }
            "HOLD-R212-FC-FTS-NOTIFY" => {
                "SQLITE-FTS5-TRIGGER-IDEMPOTENCE-AND-BOUNDED-CACHE-R212-FC-001"
            }
            "HOLD-R212-FC-SSE-DISARM" => {
                "WEB-SSE-CONNECT-TIMEOUT-DISARM-AND-BODY-CANCEL-R212-FC-002"
            }
            "HOLD-R212-FC-BOOKS-UTF8" => {
                "MOBILE-AND-UI-BOUNDED-STREAM-UTF8-AND-CCN-PARITY-R212-FC-003"
            }
            "HOLD-R213-FC-LOGO-PROXY" => {
                "LOGO-PROXY-POOLED-CLIENT-RASTER-MIME-AND-SVG-CSP-R213-FC-001"
            }
            "HOLD-R213-FC-ROLE-SWITCH" => {
                "ROLE-SWITCH-FAILCLOSED-SECURE-COOKIE-AND-NO-TOKEN-LOG-R213-FC-002"
            }
            "HOLD-R213-FC-ANALYTICS" => {
                "ANALYTICS-ROUTES-LIVE-REPO-AND-BOUNDED-CUSTOM-RANGE-R213-FC-003"
            }
            "HOLD-R214-FC-SCIM-RFC" => {
                "SCIM-PUT-404-PATCH-UNIQUENESS-AND-BOUNDED-LINEAR-MEMBERS-R214-FC-001"
            }
            "HOLD-R214-FC-SQL-DFA" => "SQL-SPLITTER-COMMENT-DFA-AND-SSRF-V6-LOW-CCN-R214-FC-002",
            "HOLD-R214-FC-VAULT-JS" => {
                "VAULT-JS-OUTER-ZEROIZE-64MIB-CAP-AND-PARALLEL-COL-ZK-R214-FC-003"
            }
            "HOLD-R215-FC-WEBHOOK-DLQ" => "WEBHOOK-RETRY-SEED-JITTER-CLAMP-AND-BOUNDS-R215-FC-001",
            "HOLD-R215-FC-STRIPE-DAG" => {
                "STRIPE-CONNECT-IMMEDIATE-TX-AND-EXACT-KAHN-DAG-R215-FC-002"
            }
            "HOLD-R215-FC-PRESSURE" => {
                "VOTE-OUTER-CAP-GOV-LOCK-CAP-AND-SEC-EVENTS-WINDOW-R215-FC-003"
            }
            "HOLD-R216-FC-KEYSET" => "VAULT-ZK-PK-TIEBREAK-AND-HYBRID-ROWID-KEYSET-R216-FC-001",
            "HOLD-R216-FC-FINANCEKIT" => {
                "MONDRIAN-HOVER-BAILOUT-AND-FINANCEKIT-EFFECTIVE-GRID-R216-FC-002"
            }
            "HOLD-R216-FC-NEWSLETTER" => "NEWSLETTER-DECOMPOSED-LOW-CCN-HANDLER-R216-FC-003",
            "HOLD-R217-FC-PLAID-TOK" => "PLAID-NO-ACCESS-TOKEN-RESPONSE-R217-FC-001",
            "HOLD-R217-FC-PROV-FAIL" => "PLAID-PROVIDER-FAILCLOSED-NO-PROD-SEED-R217-FC-002",
            "HOLD-R217-FC-PLAID-WAVE" => "PLAID-EXCHANGE-BOUNDED-4WAY-WAVES-R217-FC-003",
            "HOLD-R218-FC-LIMIT" => "SQLITE-SIGNED-LIMIT-OFFSET-CLAMP-R218-FC-001",
            "HOLD-R218-FC-VID-HEAL" => "VERIFIED-ID-SPLIT-LEASE-NO-EMAIL-LOG-R218-FC-002",
            "HOLD-R218-FC-OAUTH-BATCH" => "VAULT-OAUTH-SINGLE-SUBKEY-BATCH-R218-FC-003",
            "HOLD-R219-FC-SYNCQ" => "BROWSER-SYNC-QUEUE-BOUNDED-HONEST-RECONNECT-R219-FC-001",
            "HOLD-R219-FC-PARSERS" => "SHARE-ZERO-ALLOC-BASE64-AND-BOUNDED-PARSERS-R219-FC-002",
            "HOLD-R219-FC-TELEM" => "TELEMETRY-PROXY-PERCENT-CTRL-GUARD-R219-FC-003",
            "HOLD-R220-FC-TOPO" => "WORKFLOW-LINEAR-ADJ-TOPO-LAYOUT-R220-FC-001",
            "HOLD-R220-FC-DOCUMENSO" => "DOCUMENSO-DRAFT-POLICY-PII-SAFE-R220-FC-002",
            "HOLD-R220-FC-SANKEY" => "HOTSPOT-LOW-CCN-SANKEY-AND-SOURCES-R220-FC-003",
            "HOLD-R221-FC-NOTIF-IDOR" => "AUTH-USER-SCOPED-NOTIFICATION-SQL-R221-FC-001",
            "HOLD-R221-FC-PAY-LEDGER" => "CHECKOUT-LEDGER-POST-SESSION-R221-FC-002",
            "HOLD-R221-FC-UCP-STRIPE" => "UCP-STRIPE-PROCESSOR-WIRED-R221-FC-003",
            "HOLD-R222-FC-LIMIT-WRAP" => "SQLITE-WORKSPACE-SIGNED-LIMIT-TOTALITY-R222-FC-001",
            "HOLD-R222-FC-POOL-BATCH" => "DB-POOL-NO-NESTED-ACQUIRE-AND-BATCH-PRAGMAS-R222-FC-002",
            "HOLD-R223-FC-HTTP-WAVE" => "ADAPTER-BOUNDED-HTTP-FANOUT-R223-FC-001",
            "HOLD-R223-FC-CONF-CAP" => "INMEM-CACHE-POST-RETAIN-HARDCAP-R223-FC-002",
            "HOLD-R224-FC-BGSYNC" => "BROWSER-BG-SYNC-HONEST-STATUS-R224-FC-001",
            "HOLD-R224-FC-SSE-DUP" => "SHARED-BOUNDED-SSE-STREAM-R224-FC-002",
            "HOLD-R226-FC-WF-STUB" => "WORKFLOW-PORT-TOTALITY-AND-MEMOIZED-DDL-R226-FC-001",
            "HOLD-R226-FC-AUDIT-WAVE" => "ENGINE-BOUNDED-WRITE-FANOUT-R226-FC-002",
            "HOLD-R227-FC-GDPR-LEASE" => "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001",
            "HOLD-R227-FC-CRED-WAVE" => "GDPR-WEB-SPLIT-LEASE-AND-CHUNKED-REVOCATION-R227-FC-001",
            "HOLD-R228-FC-CLOUD-FETCH" => "BROWSER-CLOUD-FETCH-DISARMED-TIMEOUT-R228-FC-001",
            "HOLD-R228-FC-OFFLINE-ACK" => "OFFLINE-AGENT-ACK-GATED-BOUNDED-QUEUE-R228-FC-002",
            "HOLD-R229-FC-TENANT-CAP" => "SHARED-LIB-SINGLETON-MAP-BOUNDS-R229-FC-001",
            "HOLD-R229-FC-NAME-SPACE" => "PLAID-NAME-MATCH-MULTISPACE-NORM-R229-FC-002",
            "HOLD-R231-FC-MFA-OPEN" => "MFA-TOTP-PORT-NO-FAILOPEN-DEFAULT-R231-FC-001",
            "HOLD-R231-FC-GOV-STUB" => "PORT-NO-SILENT-DEFAULT-STUB-R231-FC-002",
            "HOLD-R232-FC-AUTH-POOL" => "AUTH-PRE-POOL-SHRED-CACHE-R232-FC-001",
            "HOLD-R233-FC-SAL-DEL" => "AUDIT-LOG-APPEND-ONLY-R233-FC-001",
            "HOLD-R233-FC-REAPER" => "REAPER-BOUNDED-LIMIT-R233-FC-002",
            "HOLD-R235-FC-WAL-PAR" => "WAL-AUTOCHECKPOINT-ZERO-PARITY-R235-FC-001",
            "HOLD-R235-FC-FL-CAP" => "FL-RESIDUAL-MAP-BOUND-R235-FC-002",
            "HOLD-R236-FC-OPFS-LOCK" => "WEB-OPFS-LOCK-ACQUIRE-TIMEOUT-R236-FC-001",
            "HOLD-R241-FC-SHRED-OPEN" => "SHRED-CHECK-FAIL-CLOSED-AND-PRE-POOL-PEEK-R241-FC-001",
            "HOLD-R242-FC-TOKEN-LEASE" => "DB-TOKEN-AND-SEARCH-NO-NESTED-OR-HTTP-LEASE-R242-FC-001",
            "HOLD-R243-FC-LIST-WRAP" => {
                "CRUD-REPO-NO-UNCLAMPED-USIZE-I64-AND-IMMUTABLE-AUDIT-R243-FC-001"
            }
            "HOLD-R243-FC-AUDIT-DEL" => {
                "CRUD-REPO-NO-UNCLAMPED-USIZE-I64-AND-IMMUTABLE-AUDIT-R243-FC-001"
            }
            "HOLD-R244-FC-HK-CAP" => "SQLITE-JSON-EACH-HK-CAP-AND-ASYNC-BCRYPT-R244-FC-001",
            "HOLD-R251-FC-REWARDS-DDL" => "SQL-HOTPATH-DDL-AND-REAPER-R251-FC-001",
            "HOLD-R252-FC-VEC-PARAM" => "VEC-FINITE-PARAM-AND-SCOPED-FETCH-R252-FC-001",
            "HOLD-R253-FC-PM-TX" => "PM-IMMEDIATE-TX-AND-DELETE-BOLA-R253-FC-001",
            "HOLD-R254-FC-DYN-IN" => "SQL-NO-DYNAMIC-IN-PLACEHOLDERS-GLOBAL-001",
            "HOLD-R254-FC-LIST-CLAMP" => "CRUD-LIST-LIMIT-CLAMP-GLOBAL-001",
            "HOLD-R261-FC-ADMIN-LIST" => "ADMIN-BOOTSTRAP-NO-TRUNCATED-LIST-R261-FC-001",
            "HOLD-R262-FC-PAGE-CAST" => "PAGINATION-SATURATING-AND-CLAMPED-GLOBAL-R262-FC-001",
            "HOLD-R263-FC-API-COMP" => "HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-FC-R263-FC-001",
            "HOLD-R264-FC-TL-SILENT" => "TRADELINE-NO-SILENT-UPDATE-AND-PARSER-CCN-R264-FC-001",
            "HOLD-R271-FC-POOL-MUTEX" => "POOL-STATE-SYNC-MUTEX-INLINE-DROP-R271-FC-001",
            "HOLD-R271-FC-REENTRANT" => "POOL-NO-REENTRANT-CONN-HOLD-GLOBAL-R271-FC-001",
            "HOLD-R272-FC-STAGING-ROWID" => "STAGING-RETURNING-ID-AND-POOLED-LEASE-R272-FC-001",
            "HOLD-R273-FC-PRIMARY-TX" => "SQL-EXCLUSIVE-FLAG-IMMEDIATE-TX-GLOBAL-R273-FC-001",
            "HOLD-R274-FC-METRICS-CARD" => {
                "METRICS-MATCHED-PATH-CARDINALITY-AND-TIER1-ADMISSION-R274-FC-001"
            }
            "HOLD-R274-FC-MCP-COMP" => "HTTP-MCP-COMPRESSION-AND-SHUTDOWN-JOIN-R274-FC-002",
            "HOLD-R281-FC-SESSION-SINGLE" | "HOLD-R281-FC-UNPOOLED-ADAPTER" => {
                "POOL-HOTPATH-AND-SESSION-LEASE-R281-FC-001"
            }
            "HOLD-R282-FC-LAST-ROWID" => "SQL-RETURNING-ID-GLOBAL-R282-FC-001",
            "HOLD-R283-FC-VOTE-OVERWRITE" => "GOVERNANCE-VOTE-OWNER-AND-LEDGER-R283-FC-001",
            "HOLD-R284-FC-APP-RAW-URI" => "METRICS-MATCHED-PATH-UNIVERSAL-R284-FC-001",
            "HOLD-R291-FC-COST-TRUNC" => "COST-LEDGER-SQL-AGG-NO-OLDEST-TRUNCATION-R291-FC-001",
            "HOLD-R292-FC-HTTP-CHURN" => "HTTP-ADAPTER-SINGLETON-POOL-AND-1RTT-JTI-R292-FC-001",
            "HOLD-R293-FC-PROOF-IDX" => "SCHEMA-PROOF-DATAPLANE-LEASE-INDEXES-R293-FC-001",
            "HOLD-R294-FC-SIGNCOUNT" => {
                "ATTEST-SIGNCOUNT-MONOTONIC-AND-SATELLITE-PANIC-R294-FC-001"
            }
            "HOLD-R301-FC-PROM-CARD" => "PROMETHEUS-BOUNDED-CARDINALITY-AND-UPKEEP-R301-FC-001",
            "HOLD-R302-FC-SQLITE-MASTER" => "SQL-NO-SQLITE-MASTER-AND-AUTH-GC-LIMIT-R302-FC-001",
            "HOLD-R303-FC-HTTP-POOL" => "HTTP-SINGLETON-AND-CRYPTO-RPC-DECOUPLED-R303-FC-001",
            "HOLD-R304-FC-ANCHOR-OVERWRITE" => {
                "FINOPS-AUTH-ATTRIBUTION-AND-WRITE-ONCE-ANCHOR-R304-FC-001"
            }
            "HOLD-R311-FC-MCP-INTENTS" => "DUAL-ALIAS-PAYMENT-AND-SCOPED-AUTH-R311-FC-001",
            "HOLD-R312-FC-SIGINT-ONLY" => "SIGTERM-DRAIN-AND-NONBLOCKING-PERSIST-R312-FC-001",
            "HOLD-R313-FC-UNTRIMMED-EMAIL" => "ZERO-SCAN-ROWVALUE-TRIM-AND-TTL-R313-FC-001",
            "HOLD-R314-FC-IDEM-EXEMPT" => "CLEAN-MIGRATION-CARDINALITY-POOL-HTTP-R314-FC-001",
            "HOLD-R321-FC-POLLER-NO-TIMEOUT" => "ARC-POLLER-TIMEOUT-AND-1RTT-SYNC-R321-FC-001",
            "HOLD-R322-FC-RUNTIME-SHADOWED" => "NO-RUNTIME-SHADOWED-BTREE-INDEX-R322-FC-001",
            "HOLD-R323-FC-ALIAS-LOOP" => "MIGRATION-056-AND-BATCH-ALIAS-CLAIM-R323-FC-001",
            "HOLD-R336-FC-OFFERS-DETAIL-BOLA" => {
                "PROVIDER-BOLA-AND-REPORT-ANCHOR-TIMEOUT-R336-FC-001"
            }
            "HOLD-R340-FC-CONSUMER-SHARING" => "STATIONARY-CASHFLOW-AND-UI-SEAMS-R340-FC-001",
            "HOLD-R343-FC-OFFER-ANALYTICS-SCAN" => {
                "LEASED-WORKFLOW-RUNNER-ARC-POOL-AND-M058-R343-FC-001"
            }
            "HOLD-R346-FC-SCORE-SCALE" => "WORKFLOW-DECISION-SCORE-CONTRACT-AND-3SCALE-R346-FC-001",
            "HOLD-R347-FC-REPORT-REPO-DDL" => {
                "REPORT-REPO-MEMOIZED-DDL-AND-ZERO-SCAN-SUMMARIES-R347-FC-001"
            }
            "HOLD-R348-FC-PENDING-DUP" => {
                "PLAID-PENDING-POSTED-DEDUP-AND-RETROACTIVE-CONSENT-R348-FC-001"
            }
            "HOLD-R356-FC-TEMPDIR-LEAK" => "TEST-SQLITE-TEMPDIR-ISOLATION-R356-FC-001",
            "HOLD-R356-FC-FTS-REBUILD" => "NO-READ-PATH-FTS5-REBUILD-OR-UNMEMOIZED-DDL-R356-FC-002",
            "HOLD-R357-FC-SPLIT-LEASE" => "SPLIT-LEASE-BEFORE-EXTERNAL-RPC-R357-FC-001",
            "HOLD-R358-FC-EMPTY-ACCOUNTS" => {
                "FLOW-DTI-TRANSFER-NEUTRAL-AND-RUNWAY-ACCOUNTS-R358-FC-001"
            }
            "HOLD-R359-FC-WEBHOOK-RBAC" => {
                "WEBHOOK-STATS-INTERNAL-RBAC-AND-FAILCLOSED-RESTORE-R359-FC-001"
            }
            "HOLD-W134-MULTI-TENANT-UPSERT" => "PROTO-MULTI-TENANT-UPSERT-W134-006",
            "HOLD-W135-C04-CEILING" => "AUTOCODE-TASK-BUDGET-INCLUSIVE-CEILING-W135-001",
            "HOLD-W136-NO-ABLITERATED" => "MODEL-PROVENANCE-NO-ABLITERATED-AGENT-W136-001",
            "HOLD-W136-WHISPER-LOCK" => {
                "SRV-WHISPER-PROXY-HTTP-FRAMING-AND-LOCKFREE-SPAWN-W136-002"
            }
            "HOLD-W136-IOPRIO-SEP" => "SRV-BURST-AND-DR-IOPRIO-SEPARATION-W136-003",
            "HOLD-W136-ORACLE-SCRUB" => "AGENT-ORACLE-FAILCLOSED-TIMEOUT-AND-ENV-SCRUB-W136-005",
            "HOLD-W137-PSI-ISO" => "SRV-PSI-MMAP-ISOLATION-SSOT-W137-001",
            "HOLD-W137-NOFILE" => "SRV-SYSTEMD-AI-NOFILE-65536-W137-002",
            "HOLD-W137-LEASE" => "AGENT-BENCH-RENEWABLE-FAILCLOSED-LEASE-W137-003",
            "HOLD-W137-NVME-SPEC" => "SRV-STOCK-SPECS-NVME-9100-BIFURCATION-W137-004",
            "HOLD-W138-SYSFS" => "SRV-SYSFS-DIRECT-WRITE-NO-TEMP-RENAME-W138-001",
            "HOLD-W138-ARCHIVE" => "SRV-ARCHIVE-FAILOVER-RELIABILITY-BIJECTION-W138-002",
            "HOLD-W138-PTQ1" => "SRV-MODEL-NO-CPU-FALLBACK-PTQ1-FTYPE-W138-003",
            "HOLD-W138-GOMAX" => "SRV-GO-K8S-GOMAXPROCS-CFS-ALIGN-W138-004",
            "HOLD-W138-BENCH" => "SRV-CAPACITY-BENCH-CLI-PARITY-W138-005",
            "HOLD-W140-BONSAI-DEF" => "AGT-CORE-DEFAULT-BURST-BONSAI-W140-001",
            "HOLD-W140-DOSSIER" => "AGT-LEAD-PASS2-DEEP-DOSSIER-W140-002",
            "HOLD-W140-COLDSDR" => "AGT-MAIL-COLD-SDR-NO-FALSE-P1-W140-003",
            "HOLD-W140-VERIFY-FC" => "AGT-AUTOCODE-FAILCLOSED-STILL-OPEN-W140-004",
            "HOLD-W141-USER-TURN" => "AGT-COMPACT-PRESERVES-USER-TURN-W141-001",
            "HOLD-W141-SSE-LEAK" => "AGT-GATEWAY-NO-INTERNAL-TOOL-LEAK-W141-002",
            "HOLD-W141-DRIVE-DL" => "AGT-DRIVE-SIGNED-DOWNLOAD-SANDBOX-W141-003",
            "HOLD-W141-DOSSIER-FT" => "AGT-LEAD-EMPTY-BATCH-DOSSIER-FALLTHROUGH-W141-004",
            "HOLD-W120-BW-FLASH" => "GPU-RGB-BLACKWELL-0X75-64B-SRAM-NO-FLASH-001",
            "HOLD-W120-HUE-SCOPE" => "HUE-OFFICE-GROUP1-SCOPED-24X7-AMBIENT-SYNC-001",
            "HOLD-W121-DO-COUNT" => "EDGE-DO-O1-COLD-WAKE-AND-WEBHOOK-COUNTS-001",
            "HOLD-W121-PG-POS" => "POSTGRES-TWENTY-POSITION-AND-AGENT-REPORT-INDEX-001",
            "HOLD-W121-SYS1-GATE" => "AGT-SYSTEMONE-4SLOT-MCP-OPENWORLD-AND-DELEGATION-001",
            "HOLD-W122-COLD-EOD" => "AGT-COLD-ENCLAVE-EOD-AND-COALESCED-SABLIER-001",
            "HOLD-W122-TOOL-NOOP" => "AGT-TOOL-HEALTH-MISSING-KEY-NOOP-GUARD-001",
            "HOLD-W122-MANIFEST" => "SRV-MULTI-COMPONENT-DEPLOY-MANIFEST-ATTEST-001",
            "HOLD-W122-DO-CCN" => "EDGE-WEBHOOK-REPLAY-OUTCOME-CCN-BOUND-001",
            "HOLD-W123-GZIP" => "PERF-REQWEST-WIRE-COMPRESSION-ENABLED-001",
            "HOLD-W123-ROUTER-COMP" => "PERF-HTTP-ROUTER-COMPRESSION-SSE-VIDEO-SAFE-001",
            "HOLD-W123-GQL" => "PERF-TWENTY-GRAPHQL-ADAPTIVE-PROJECTION-001",
            "HOLD-W123-EMBED-BATCH" => "PERF-EMBEDDINGS-SINGLE-BATCH-NO-NPLUS1-001",
            "HOLD-W123-SABLIER" => "SRV-SABLIER-REENTRANT-WAKE-AND-POST-FLUSH-STAMP-001",
            "HOLD-W70-AUTOCODE-ORDER" | "HOLD-W70-AGENT-ROUNDROBIN" => {
                "AUTOCODE-TIER-P0-DOMINANCE-001"
            }
            "HOLD-W70-GOV-NO-SWAP" => "GPU-SWAP-EPOCH-EXCLUSIVE-001",
            "HOLD-W70-COLD-NO-SMART" => "SRV-COLD-VAULT-SMART-QUOTA-001",
            "HOLD-W70-QUEUE-NO-DLQ" => "QUEUE-ZERO-DROP-DURABLE-INGRESS-001",
            "HOLD-W70-REPLAY-NO-WAL" => "SQLITE-REPLAY-WAL-CHECKPOINT-001",
            "HOLD-W70-ALPR-QUERY" => "PRIVACY-NO-PERSONAL-SURVEILLANCE-001",
            "HOLD-W70-FC-REEMBED-SIM" => "REPO-SEPARATION-NO-SIM-CORE-IN-FC-001",
            "HOLD-W71-SD-MAX-VRAM" | "HOLD-W71-SD-OPENAI-ROUTE" => {
                "MEDIA-SDAPI-TXT2IMG-EPOCH-CFG1-001"
            }
            "HOLD-W71-COLD-VAULT-NO-FADVISE" => "SRV-COLD-VAULT-INCREMENTAL-FADVISE-001",
            "HOLD-W71-MCP-SILENT-ERR" => "AGENT-MCP-FAIL-FORWARD-LOG-001",
            "HOLD-W71-ROI-UNGROUNDED" => "LEAD-ROI-PROMPT-GROUNDED-UNITS-001",
            "HOLD-W71-ISP-STAGE0-GAP" => "LEAD-STAGE0-ISP-NOREPLY-FIREWALL-001",
            "HOLD-W71-CATALOG-DERIVE-TITLE" => "RESEARCH-CATALOG-NO-RUST-ATTR-TITLE-001",
            "HOLD-W72-GATEWAY-NO-TOWER" | "HOLD-W72-VERIFIER-NO-LUHN" => {
                "AGENT-GATEWAY-TOWER-INTEGRITY-001"
            }
            "HOLD-W72-FC-LOCAL-NO-AUTH" | "HOLD-W72-FC-ROUTE-LEAK" => "FC-LOCAL-AI-BRIDGE-AUTH-001",
            "HOLD-W72-SD-OLD-FLAGS" | "HOLD-W72-NETPOL-NO-WEB" => "SRV-SD-FLUX-MODERN-FLAGS-001",
            "HOLD-W73-WAL-NO-LIMIT" => "SQLITE-WAL-JOURNAL-SIZE-LIMIT-001",
            "HOLD-W73-SQLD-NO-HOST" => "SQLD-PODIP-HOST-HEADER-001",
            "HOLD-W73-SSE-NO-MASK" => "AGENT-SSE-AND-TOOL-PII-MASK-001",
            "HOLD-W73-MAC-GLOBAL-STARVE" | "HOLD-W73-MAC-NO-SURFACE-FN" => {
                "AUTOCODE-PER-REPO-DIRTY-ISOLATION-001"
            }
            "HOLD-W73-BILLING-NO-GATE" => "AGENT-BILLING-CHARTER-KEY-GATE-001",
            "HOLD-W74-ROUTER-ZERO-CTX" => "LOCAL-LLM-ROUTER-CTX-AND-ENV-PARITY-001",
            "HOLD-W74-RICE-TIE-IGNORE-BASE" | "HOLD-W74-AUTOCODE-NO-CONVERGE" => {
                "AIS-RICE-MONOTONE-SINGLE-CONVERGE-001"
            }
            "HOLD-W74-ONTO-AUTO-PUBLISH" | "HOLD-W74-SOCIAL-WAL-64M" => {
                "ONTOLOGY-ENCLAVE-AND-BUDGET-ISOLATION-001"
            }
            "HOLD-W75-REDIS-FSYNC" | "HOLD-W75-DASH-SHA" => {
                "TWENTY-DASHBOARD-HASH-STABILITY-AND-REDIS-AOF-001"
            }
            "HOLD-W75-FINOPS-MIX" => "FINOPS-THREE-LEDGER-STRICT-SEPARATION-001",
            "HOLD-W75-INF-SWITCH" => "INFERENCE-MODE-REVERSIBLE-SWITCH-AND-EGRESS-SANITIZE-001",
            "HOLD-W75-OSC-GUARD" => "FRONTIER-CIRCUIT-BREAKER-AND-OSC-GUARD-001",
            "HOLD-W76-GEM4-DEF" => "GEMINI4-HYDROGEN-CARBON-PRICING-AND-DEFAULT-001",
            "HOLD-W76-MOE-14B" => "LOCAL-BURST-MOE-OVER-SPILLED-DENSE-14B-001",
            "HOLD-W76-ONTO-SEED" => "ONTOLOGY-SEED-IDEMPOTENT-MERGE-001",
            "HOLD-W76-K8S-REV" => "K8S-REV-HISTORY-AND-NON-DESTRUCTIVE-DOCKER-LOG-001",
            "HOLD-W77-OSINT-UNGATED" | "HOLD-W77-CRM-LOOP" => "OPS-RICE-CASCADE-STAGE-GATE-001",
            "HOLD-W77-XYZ-STORE-BLEED" => "ENCLAVE-OUTBOX-NO-RAW-STORE-BLEED-001",
            "HOLD-W77-MOE-THRASH" => "LOCAL-BURST-SINGLE-MOE-RESIDENCY-001",
            "HOLD-W77-IPV4-GPU429" => "MCP-GOV-IPV4-AND-GPU-429-BACKOFF-001",
            "HOLD-W78-CRM-UNPAGINATED" | "HOLD-W78-CRM-CLEANUP" => {
                "CRM-TASK-SYNC-PAGINATED-PREFIX-DEDUP-001"
            }
            "HOLD-W78-CURSOR-FREEZE" => "AUTOCODE-SKIP-ADVANCES-PORTFOLIO-CURSOR-001",
            "HOLD-W78-BURST-GEMMA12B" | "HOLD-W78-MODELS-THINK" => {
                "BURST-MOE-35B-DEFAULT-AND-ZERO-THINK-001"
            }
            "HOLD-W78-FINOPS-EXPIRED" => "FINOPS-PRE-DEADLINE-DAYS-NONZERO-001",
            "HOLD-W79-NWS-UNBOUNDED" => "NWS-ALERTS-ACTIVE-FILTERED-LDJSON-001",
            "HOLD-W79-CRM-NO-429-GATE" | "HOLD-W79-CRM-HYGIENE-LATCH" => {
                "CRM-CLEANUP-DELETE-FIRST-429-AWARE-001"
            }
            "HOLD-W79-OSS-HOUSE-BLEED" => "AIS-EXTERNAL-OSS-ZERO-HOUSE-POLICY-BLEED-001",
            "HOLD-W79-ARCHIVE-FAILOVER" => "ARCHIVE-SSD-FAILOVER-OFFLINE-SPINDLE-001",
            "HOLD-W79-C-UNSAFE-STRCPY" => "C-UNSAFE-MEM-OR-CMD-001",
            "HOLD-W80-DOCKER-VOL-PRUNE" => "SRV-NO-DOCKER-VOLUME-PRUNE-K3S-HOSTPATH-001",
            "HOLD-W80-BURST-CACHE-RAM" => "SRV-BURST-CACHE-RAM-AND-QWEN4-SPLIT-PARITY-001",
            "HOLD-W80-ROUTER-CTX-BLIND" => "AGENT-ROUTER-PROBE-CTX-MODEL-AWARE-001",
            "HOLD-W80-TREASURY-NO-RETRY" => "AGENT-TREASURY-FISCAL-TRANSIENT-RETRY-001",
            "HOLD-W81-NVME-APST-DEFAULT" => "SRV-NVME-PCIE-X8-WITNESS-AND-APST-001",
            "HOLD-W81-NVME-SMART-MISSING" => "SRV-NVME-SMART-AND-CGROUP-IOMAX-001",
            "HOLD-W81-SYS1-NO-KV-UNIFIED" => "SRV-SYSTEMONE-KV-UNIFIED-AND-SD-MMAP-001",
            "HOLD-W81-SD-NO-PRE-UNLOAD" => "AGENT-SD-PRE-UNLOAD-BURST-LOW-RAM-001",
            "HOLD-W82-SD-14G-STALL" => "SRV-SD-16G-HEADROOM-AND-LLAMA-CACHE-1024-001",
            "HOLD-W82-SYNC-BIJ-NVME" => "SRV-HOST-CONFIG-SYNC-VERIFY-BIJECTION-001",
            "HOLD-W82-COLD-SABLIER" => "AGENT-COLD-SABLIER-NO-BACKGROUND-WAKE-001",
            "HOLD-W82-INFLIGHT-DELETE" => "AGENT-AUTOCODE-INFLIGHT-STRIKE-PROMOTE-NOT-DELETE-001",
            "HOLD-W83-DENSE-NO-NGRAM" => "SRV-SPEC-DENSE-NGRAM-AND-DFLASH2-001",
            "HOLD-W83-DAEMON-NO-8094-UNLOAD" => "SRV-IDLE-BURST-8094-UNLOAD-001",
            "HOLD-W83-LEAD-PERSON-OSINT" => "LEAD-B2B-NO-PERSON-OSINT-AND-BUDGET-PIVOT-001",
            "HOLD-W83-ONTOLOGY-PII" => "ONTOLOGY-GTM-NAMESPACE-AND-ZERO-PII-WRITE-001",
            "HOLD-W84-SYS1-1536M" | "HOLD-W84-INF-NO-MEMO" => {
                "SRV-SYSTEMONE-2G-HEADROOM-AND-MEMO-001"
            }
            "HOLD-W84-NVME-NO-ROOT-PORT" => "SRV-NVME-CPU-PEG-ROOT-WITNESS-AND-CUTOVER-001",
            "HOLD-W84-DAEMON-NO-RECLAIM" => "SRV-IDLE-BURST-CGROUP-FILE-RECLAIM-001",
            "HOLD-W84-HWTWIN-NO-CAL" => "AIS-HW-TWIN-CALIBRATED-PARETO-001",
            "HOLD-W85-MODELS-NGRAM-MOD" => "SRV-DENSE-NGRAM-SIMPLE-AND-MODELS-SSOT-001",
            "HOLD-W85-HOSTOPS-NO-APST" | "HOLD-W85-VERIFY-NO-APST" => {
                "SRV-NVME-APST-SYSFS-ENFORCE-AND-VERIFY-001"
            }
            "HOLD-W85-CGROUPS-NO-IDLE-GATE" => "SRV-CGROUP-RECLAIM-WRITABLE-CONTROLPLANE-001",
            "HOLD-W85-BENCH-SINGLE-MODEL" => "AGENT-BENCH-MULTIMODEL-IDENTICAL-SUITE-001",
            "HOLD-W86-PSI-RAW-MEMAVG10" => "SRV-PSI-SUBHIERARCHY-MEM-PRESSURE-001",
            "HOLD-W86-DAEMON-NO-CPUSTAT" => "SRV-DAEMON-BURST-CPUSTAT-ACTIVITY-001",
            "HOLD-W86-GEMINI-48G-LOCKOUT" => "AGENT-QWEN4-NVME-FAST-TIER-UNLOCK-001",
            "HOLD-W86-BENCH-2TURN-STATIC" => "AGENT-BENCH-FIXPOINT-MULTITURN-RAII-001",
            "HOLD-W87-MSR-NO-BCLK-CLAMP" => "SRV-BCLK-COMPENSATED-TURBO-MSR-001",
            "HOLD-W87-DAEMON-NO-TCPMSS" | "HOLD-W87-REDIS-NO-TRUNCATED" => {
                "SRV-WG-TCPMSS-DAEMON-AND-REDIS-AOF-001"
            }
            "HOLD-W87-INF-NO-VRAM-YIELD" | "HOLD-W87-AUTOCODE-NO-ESCAPE-LOG" => {
                "AGENT-VRAM-PRIMARY-YIELD-AND-RULE-SYNTH-001"
            }
            "HOLD-W87-MEDIA-BRAND-DRIFT" | "HOLD-W87-MEDIA-NO-LICENSE-GATE" => {
                "MEDIA-BRAND-THEME-PARITY-AND-APACHE2-WEIGHTS-001"
            }
            "HOLD-W88-MSR-NO-VF-COOLER" | "HOLD-W88-DAEMON-NO-RATCHET" => {
                "SRV-VF-COOLER-42X-ADMISSION-AND-MCE-GUARD-001"
            }
            "HOLD-W88-BENCH-NO-CANARY" => "AGENT-BENCH-GEMINI-PAID-CANARY-AND-SANITIZE-001",
            "HOLD-R360-FC-ZERO-INVERSION" => "ZERO-VALUE-PRIOR-INVERSION-GUARD-R360-FC-001",
            "HOLD-R361-FC-MULTI-GATE" => "MULTI-GATE-DECISION-ROUTING-R361-FC-001",
            "HOLD-R363-FC-ADMISSIBILITY" => {
                "BATCH-PROFILE-HYDRATION-AND-OFFER-ADMISSIBILITY-R363-FC-001"
            }
            "HOLD-R364-FC-REPORTS-OR" => "DISJOINT-INDEXED-REPORTS-LIST-R364-FC-001",
            "HOLD-R366-FC-CONSENT-BLEED" => {
                "PROVIDER-SCOPED-CONSENT-AND-PRIVATE-SHARE-ISOLATION-R366-FC-001"
            }
            "HOLD-R367-FC-UNSCOPED-LIST" => "NO-UNSCOPED-CRUD-LIST-IN-TENANT-ROUTES-R367-FC-001",
            "HOLD-R368-FC-FAKE-700" => "NO-FABRICATED-APPLICANT-SCORE-FALLBACK-R368-FC-001",
            "HOLD-R369-FC-BLOB-LIST" => "NO-REPORT-LIST-FULL-BLOB-OR-INSERT-REREAD-R369-FC-001",
            "HOLD-R370-FC-PROFILE-FANOUT" => "NO-BUFFER-UNORDERED-PROFILE-FANOUT-R370-FC-001",
            "HOLD-W143-STILL-OPEN-QUAR" => "AGT-AUTOCODE-TERMINAL-QUARANTINE-CLOSURE-W143-001",
            "HOLD-W143-SQLD-ORG-DEFAULT" => "FC-SQLD-INTERNAL-HOST-AUTH-BOUNDARY-W143-003",
            "HOLD-W143-HRANA-IDLE-25S" => "FC-HRANA-IDLE-TTL-LT-SQLD-10S-W143-004",
            "HOLD-W143-ROOT-NOTFOUND" => "WEB-ROOT-NOTFOUND-NO-NEXT-INTL-CONTEXT-W143-005",
            "HOLD-W143-CAL-MEMO" => "AGT-CAL-SINGLE-CONTAINER-MEMO-W143-006",
            "HOLD-W143-WARM-PREEMPT" => "AGT-BURST-PREEMPTIBLE-WARM-LEASE-W143-007",
            "HOLD-W146-HRANA-STORE-FIRST" => "HRANA-PROACTIVE-REFRESH-AND-POOL-DRAIN-001",
            "HOLD-W146-STATIC-NONCE" => "NEXT-STATIC-LOCALE-NO-HEADERS-NONCE-001",
            "HOLD-W146-ZSTD-BACKUP" => "PRE-AEAD-BOUNDED-PADDED-ZSTD-001",
            "HOLD-W146-MAC-BLANKET" => "AUTOCODE-FILE-DISJOINT-MAC-FENCE-001",
            "HOLD-W146-OATH-IMAP" | "HOLD-W146-OATH-PREVIEW" => "AGENT-OATH-NO-PAPER-GATE-001",
            "HOLD-W146-CF-DNS" => "CF-WORKER-ROUTE-DNS-BIJECTION-001",
            "HOLD-W155-POSTHOG-WILDCARD-PROXY" => "WEB-POSTHOG-SDK-PROXY-STRICT-ALLOWLIST-W155-001",
            "HOLD-W155-POSTHOG-AVX2-PRELOAD" => {
                "SRV-POSTHOG-IVYBRIDGE-COMPAT-AND-COW-BOUND-W155-002"
            }
            "HOLD-W155-CUSTODY-ANON-HEX" => "SRV-DOCKER-COMPOSE-CUSTODY-NO-ANON-VOLUMES-W155-003",
            "HOLD-W155-CONVERGE-NON-POLYGLOT" => {
                "AGENT-CONVERGE-POLYGLOT-GATE-AND-MEMOIZED-BACKLOG-W155-004"
            }
            "HOLD-W155-FC-SIM-MANIFEST" => "FC-CLEAN-REPO-SEPARATION-GITIGNORED-RESIDUE-W155-005",
            "HOLD-W156-POSTHOG-LOW-GRANIAN-RSS" => {
                "SRV-POSTHOG-GRANIAN-RSS-AND-RETENTION-BOUNDS-W156-001"
            }
            "HOLD-W156-WATCHDOG-FINITE-TASK" => {
                "AGENT-WATCHDOG-FINITE-TASK-SEPARATION-AND-OPENMETRICS-W156-002"
            }
            "HOLD-W156-AUTOCODE-SPLIT-DEBUG0" => {
                "AGENT-AUTOCODE-POOLED-WORKTREE-MTIME-AND-UNIFIED-DEBUG0-W156-003"
            }
            "HOLD-W156-FC-SIM-RESIDUE" => {
                "FC-CLEAN-SEPARATION-ZERO-RESIDUE-AND-AIS-PARITY-W156-004"
            }
            "HOLD-W156-LEAD-UNPAGINATED-LIMIT50" => {
                "AGENT-DUAL-PLANE-LOCAL-OPS-AND-PAGINATED-LEAD-FUNNEL-W156-005"
            }
            "HOLD-W157-ESCALATION-MISSING-GOOGLE-FALLBACK" => {
                "AGENT-ESCALATION-SANITIZED-CLOUD-FALLBACK-AND-PII-CONFINEMENT-W157-001"
            }
            "HOLD-W157-VOICE-NO-BARGEIN-NO-REDACT" => {
                "VOICE-TWILIO-SIG-BARGEIN-GUARDRAILS-AND-BRAND-LEXICON-W157-002"
            }
            "HOLD-W157-LEAD-CACHE-EMPTY-EVIDENCE" => {
                "LEAD-APEX-WWW-REDIRECT-AND-CORROBORATED-DRAFT-GATE-W157-003"
            }
            "HOLD-W157-THREAT-HUNTER-NO-MAD" => {
                "SEC-THREAT-HUNTER-MAD-SHANNON-LEVENSHTEIN-RBA-W157-004"
            }
            "HOLD-W157-BILLING-NO-FPA-VARIANCE" => {
                "FINOPS-FPA-VARIANCE-AND-APPROVAL-AUDIT-THREE-LEDGER-SAFE-W157-005"
            }
            "HOLD-W158-MAIL-MISSING-SORT-AND-VALKEY-CAP" => {
                "MAIL-SIEVE-SORT-AND-VALKEY-MAXMEMORY-W158-001"
            }
            "HOLD-W158-RSPAMD-UNBOUNDED-AUTH-DISCOUNT" => "MAIL-RSPAMD-AUTH-DISCOUNT-CAP-W158-002",
            "HOLD-W158-LEAD-PREFIX-NO-NEGATION-STRIP" => {
                "LEAD-WORD-BOUNDARY-AND-NEGATION-SAFE-SCORING-W158-003"
            }
            "HOLD-W158-UNBOUNDED-VECTOR-SCAN" => "PERF-BOUNDED-VECTOR-SCAN-AND-LRU-CAP-W158-004",
            "HOLD-W158-CFPB-NO-CIRCUIT-BREAKER" => "PERF-GOV-API-CIRCUIT-BREAKER-W158-005",
            "HOLD-W159-LEAD-FAIL-CLOSED-96KB" => {
                "LEAD-STREAMING-HTML-PREFIX-AND-DEEP-DISCOVERY-W159-001"
            }
            "HOLD-W159-LEAD-BATCH-3" => "LEAD-SINGLE-DEEP-CADENCE-W159-002",
            "HOLD-W159-MISSING-PERSONA-MULTIPLIER" => "LEAD-PERSONA-FUNCTION-MULTIPLIER-W159-003",
            "HOLD-W159-UNBOUNDED-MORTGAGE-DEFAULT" => {
                "LEAD-ROI-CONSERVATIVE-MORTGAGE-VOLUME-W159-004"
            }
            "HOLD-W160-NOTE-TARGET-WRONG-FK" => "LEAD-TWENTY-NOTE-TARGET-FK-AND-UPSERT-W160-001",
            "HOLD-W160-NO-DEFER-ON-PREEMPT" => {
                "LEAD-DEFER-ON-PREEMPT-AND-PRE-APOLLO-ORDER-W160-002"
            }
            "HOLD-W160-MEDIA-NO-CRITICAL-PREEMPT" => {
                "AGENT-MEDIA-BACKFILL-PREEMPT-BACKOFF-W160-003"
            }
            "HOLD-W160-SUPERVISOR-NO-AGENT-HEALTH" => {
                "AGENT-SUPERVISOR-RUNNING-AGENT-OPS-HEALTH-W160-004"
            }
            "HOLD-W161-UTF8-BYTE-SLICE" => "RUST-UTF8-CHAR-BOUNDARY-SLICE-W161-001",
            "HOLD-W161-NO-FREEMAIL-STAGE0-SKIP" => {
                "LEAD-FREEMAIL-INTERNAL-DISJOINT-AND-TOKEN-FLOOR-W161-002"
            }
            "HOLD-W161-MAILDIR-NO-UID5000-CHOWN"
            | "HOLD-W161-DIGEST-SIEVE-MISS"
            | "HOLD-W161-SECRETARY-NO-DIGEST-HDR" => {
                "MAIL-DOVECOT-UID5000-AND-DIGEST-SIEVE-PARITY-W161-003"
            }
            "HOLD-W161-TIMER-INLINE-REQWEST" => "SRV-TIMER-HTTP-CLIENT-SINGLETON-W161-005",
            "HOLD-W162-STRESS-FLASHES-RED" | "HOLD-W162-HUE-NO-QUIET-GUARD" => {
                "HUE-ALERT-QUIET-HOURS-OFFICE-SCOPE-AND-NONINTRUSIVE-STRESS-W162-001"
            }
            "HOLD-W162-BCLK-DIV-0X198" => {
                "HW-BCLK-INVARIANT-TSC-ONCELOCK-NO-SCALING-FREQ-DIV-W162-002"
            }
            "HOLD-W162-CRTSH-NO-DEDUP-OR-CIRCUIT" => {
                "OSINT-CRTSH-BIMODAL-STREAM-PREFIX-AND-CIRCUIT-W162-003"
            }
            "HOLD-W162-AUTOCODE-NO-FAMILY-BREAKER" => {
                "AUTOCODE-RULE-FAMILY-CIRCUIT-BREAKER-W162-004"
            }
            "HOLD-W163-SCHEDULER-DISCARDS-OPS-RICE" => {
                "OPS-BACKLOG-RICE-DISPATCH-NO-DISCARD-AND-PERSISTED-WM-W163-001"
            }
            "HOLD-W163-OPS-CTX-MISSING-LAYERS" => {
                "OPS-CONTEXT-PACK-FIVE-LAYER-KV-SAFE-FRESHNESS-W163-002"
            }
            "HOLD-W163-MISSING-6ADDRESS-LAYER" => {
                "ONTOLOGY-FEEDBACK-SIX-ADDRESS-ATTRIBUTION-W163-003"
            }
            "HOLD-W163-MAIL-STARTTLS-30S" => "MAIL-PROXY-STARTTLS-TIMEOUT-15S-BOUND-W163-004",
            "HOLD-W164-SANDBOX-NO-FENCE" => "AUTOCODE-THREE-POINT-FILE-DISJOINT-MAC-FENCE-W164-001",
            "HOLD-W164-MAC-PUSH-UNBOUNDED" => {
                "MAC-PRESENCE-BOUNDED-GIT-PUSH-TTL-AND-EXACT-REPO-MATCH-W164-002"
            }
            "HOLD-W164-WHOLE-REPO-FREEZE" => "AUTOCODE-MAC-COWORK-NO-WHOLE-REPO-FREEZE-W164-003",
            "HOLD-W164-MAC-CONVERGE-ENV" => {
                "CONVERGE-MAC-UNIT-ENV-AND-ORIGIN-CAS-SINGLE-TRUNK-W164-004"
            }
            "HOLD-W164-CARGO-GC-AUTO" => {
                "CARGO-SANDBOX-NO-GLOBAL-GC-AUTO-AND-DECOUPLED-TEST-LOCK-W164-005"
            }
            "HOLD-W164-HOT-HTTP-BUILDER" => {
                "HTTP-CLIENT-ONCELOCK-POOL-REUSE-NO-HOT-BUILDER-W164-006"
            }
            "HOLD-W164-CELERY-MEM-FLOOR" => {
                "VERIFY-ZOMBIE-TWO-SAMPLE-AND-POSTHOG-MEMORY-FLOOR-W164-007"
            }
            "HOLD-W164-SEC-NO-OPS-SUFFIX" => {
                "OPS-CONTEXT-KV-SAFE-USER-SUFFIX-NO-SYSTEM-PROMPT-MUTATION-W164-008"
            }
            "HOLD-R385-LINEAR-REGEX-LOOP" => "PERF-REGEXSET-DFA-001",
            "HOLD-R385-REPLAY-ACTIVE-EVICT" => "PERF-SHARDED-LRU-002",
            "HOLD-R385-POLL-INLINE-HTTP" => "BACKEND-SINGLETON-HTTP-001",
            "HOLD-R385-INLINE-THEME-TOGGLE" => "UI-SINGLETON-TOGGLE-004",
            "HOLD-R386-MOD-SHADOW" => "RUST-UNMOUNTED-MOD-SHADOW-001",
            "HOLD-R386-LOCK-SUBPROCESS" => "CONCURRENCY-LOCK-SUBPROCESS-001",
            "HOLD-R386-SELF-BLEED-FIXTURE" => "AIS-SELF-BLEED-FIXTURE-002",
            "HOLD-R386-SANDBOX-CONVERGE" => "SANDBOX-CACHE-PRESERVE-001",
            "HOLD-R387-CWD-LAYOUT-BLEED" => "AIS-HERMETIC-ROOT-LAYOUT-001",
            "HOLD-R387-SORT-BY-RECOMPUTE" => "PERF-SORT-CACHED-KEY-003",
            "HOLD-R387-CACHE-NO-FLOCK" => "CACHE-CROSS-PROC-FLOCK-001",
            "HOLD-R388-SSR-AUTH-CACHE" => "SEC-SSR-NO-CACHE-AUTH-NONCE-001",
            "HOLD-R388-TEST-SRC-WRITE" => "TEST-NO-SOURCE-TREE-WRITE-001",
            "HOLD-R388-TEST-MTIME-ORDER" => "TEST-NO-GIT-MTIME-ORDER-ASSERT-001",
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

/// Evaluate Round-78+ and Round-81 path-blind OOD generalization under strictly untagged
/// realistic workspace paths (`unseen_ood_<k>/...`, zero `holdout_` or `relocated/` prefixes).
#[must_use]
pub fn evaluate_holdout_untagged_ood(seed: u64) -> (usize, usize, Vec<String>) {
    let core_pallets = BTreeSet::from([PalletKind::Core]);
    let srv_pallets = BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]);
    let res_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Research]);
    let fc_pallets = BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]);
    let mut cases = holdout_cases_batch_31(&core_pallets, &srv_pallets, &res_pallets, &fc_pallets);
    cases.extend(holdout_cases_batch_32(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_33(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_34(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_35(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_36(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_37(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_38(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_39(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_40(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_41(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_42(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_43(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_44(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_45(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_46(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_47(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_48(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_49(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_50(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_51(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_52(
        &core_pallets,
        &srv_pallets,
        &res_pallets,
        &fc_pallets,
    ));
    cases.extend(holdout_cases_batch_53(&core_pallets, &srv_pallets));
    cases.extend(holdout_cases_batch_54(&core_pallets));
    cases.push((
        "OOD-R78-SQL-UNBOUNDED",
        "apps/product/engine/src/repositories/unseen_batch.rs",
        "pub async fn write_many(ids: &[String]) { let q = vec![\"(?, ?, ?)\"; ids.len()].join(\", \"); let _ = q; }\n",
        fc_pallets.clone(),
        CompositionalEvasionOp::WhitespaceAndCommentSplit,
    ));
    cases.push((
        "OOD-R78-GQL-BOMB",
        "apps/service/crm/src/logic-functions/src/logic-functions/unseen-gql-ast.ts",
        "export function isReadOnlyGraphqlQuery(q: string) { const ast = parse(q, { noLocation: true, maxTokens: 500 }); return !!ast; }\n",
        fc_pallets,
        CompositionalEvasionOp::WhitespaceAndCommentSplit,
    ));
    let mut tp = 0usize;
    let total = cases.len();
    let mut missed = Vec::new();
    for (id, rel, src, pallets, op) in &cases {
        let eff_rel = format!("unseen_ood_{}/{}", seed % 97, rel);
        let eff_src = apply_metamorphic_evasion(src, rel, *op, seed);
        let hits = scan_file_boundaries(Path::new("."), Path::new(&eff_rel), &eff_src, pallets);
        let expected = match *id {
            "HOLD-V68-PLAID-PLAINTEXT-SYNC" => "PLAID-ENCRYPTED-TOKEN-REPO-AND-POOL-001",
            "HOLD-V68-MCP-ORIGIN-PREFIX" => "MCP-ORIGIN-URL-AUTHORITY-AND-ENV-001",
            "HOLD-V68-CRM-GCP-RAW-PROJECT"
            | "HOLD-V68-CRM-HOGQL-UNVALIDATED"
            | "HOLD-V68-CRM-FETCH-UNBOUNDED" => "CRM-OUTBOUND-TENANT-HOGQL-AND-STREAM-CAP-001",
            "HOLD-V68-WEB-UNPOOLED-USERDB" => "WEB-USER-DB-SHARED-POOL-001",
            "HOLD-V69-BURST-NO-MODEL" => "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
            "HOLD-V69-GOV-P0-SAVEPOINT" => "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
            "HOLD-V69-XYZ-IN-COM-CRM" => "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
            "HOLD-V70-SABLIER-HEAVY-SAT" => "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
            "HOLD-V70-TRAEFIK-SSE-BUF" => "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
            "HOLD-V70-WORKER-SSE-DEADLINE" => "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
            "HOLD-V70-GATEWAY-LIVE-SSE" => "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
            "HOLD-V71-DEAD-LEGACY-POOL" => "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
            "HOLD-V71-ROUTE-SHARED-DB" => "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            "HOLD-V71-OPFS-SYNC-PLAID" => "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
            "HOLD-V71-MCP-SSRF-AND-CORS" => "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
            "HOLD-V71-CRM-HTTP-SAFETY" => "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
            "HOLD-V72-KV-STRIDE-COMPACT" => "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
            "HOLD-V72-BURST-P0-PREEMPT" => "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
            "HOLD-V72-PROM-EMPTY-CONT" => "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
            "HOLD-V72-CASCADE-LOCK" => "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
            "HOLD-V73-TWENTY-GQL-LAYOUT" => "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
            "HOLD-V73-EPHEMERAL-CTX" => "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
            "HOLD-V73-DASH-AGG-SIM" => "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
            "HOLD-V74-PASSIVE-CTX" => "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
            "HOLD-V74-P0-FALLBACK" => "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
            "HOLD-V74-BG-DETERMINISTIC" => "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
            "HOLD-V74-KEPLER-TJMAX" => "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
            "HOLD-V76-SRV-NEUTRALITY" => "SERVER-TENANT-NEUTRALITY-NO-GOVERNANCE-LEAK-001",
            "HOLD-V76-TEAM-ROUTING" => "ENTITY-GOVERNANCE-BOARD-VS-TEAM-ROUTING-001",
            "HOLD-V76-DAO-ENCLAVE" => "DAO-ZERO-HUMAN-EYES-ENCLAVE-ISOLATION-001",
            "HOLD-V76-SEC-MIME-NO4B" => "SECRETARY-MIME-DECODE-AND-NO-4B-OOM-001",
            "HOLD-V76-CRM-CLEANUP" => "CRM-GAUGE-TASK-REOPENABLE-AND-SELF-CLEANUP-001",
            "HOLD-V76-SEC-THROTTLE" => "SECRETARY-REMINDER-THROTTLE-AND-SYSTEMONE-FALLBACK-001",
            "HOLD-V77-TWENTY-CHANNEL" => "ROSTER-MAILBOX-NO-PLACEHOLDER-BIJECTION-001",
            "HOLD-V77-REMINDER-ASSIGN" => "SECRETARY-REMINDER-ASSIGNEE-AND-TIER-GUARD-001",
            "HOLD-V77-POST-SEND-SMS" => "SECRETARY-POST-SEND-COMMIT-AND-SMS-FALLBACK-001",
            "HOLD-V77-CAL-GUEST-JWT" => "CALENDAR-REMINDER-JWT-HOST-ONLY-ISOLATION-001",
            "HOLD-V77-PROBE-SLUG" => "PROBE-DEGRADATION-SLUG-PARITY-AND-DAO-SKIP-001",
            "HOLD-V77-WEBHOOK-SYS1" => "WEBHOOK-DIRECT-CRM-STAGE-AND-SYSTEMONE-MAIL-001",
            "HOLD-V78-GW-USAGE" => "AI-GATEWAY-USAGE-NO-CACHED-DOUBLECOUNT-001",
            "HOLD-V78-GW-CTX" => "AI-GATEWAY-VIRTUAL-SLIDING-CTX-WINDOW-001",
            "HOLD-V78-GW-BUDGET" => "AI-GATEWAY-TOOL-BUDGET-AND-BURST-SUBTRACT-001",
            "HOLD-V78-GW-POSTURE" => "AI-GATEWAY-SECURITY-POSTURE-NO-HOST-LEAK-001",
            "HOLD-V78-STALE-STREAM" => "TWENTY-CHAT-STALE-STREAM-WATCHDOG-001",
            "HOLD-V79-OAUTH-BASIC-LEASE" => "OAUTH-RFC6749-BASIC-WHOOP-LEASE-001",
            "HOLD-V79-VAULT-VC2-SHRED" => "VAULT-CREDENTIAL-SHRED-AAD-001",
            "HOLD-V79-SHARED-SCRUB-OPCHAIN" => "DATAPLANE-SHARED-SCRUB-AND-OPCHAIN-001",
            "HOLD-V79-MISSINGNESS-UTC-FHIR" => "INGEST-MISSINGNESS-UTC-FHIR-BUNDLE-001",
            "HOLD-V80-OAUTH-FENCED-CAS-REVOKE" => "OAUTH-FENCED-CAS-AND-DISCONNECT-REVOKE-001",
            "HOLD-V80-DELETE-TENANT-IDOR" => "MULTI-TENANT-DELETE-OWNER-PUSHDOWN-001",
            "HOLD-V80-MUSIC-OBS-4WAY-DDL" => "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            "HOLD-V80-BROWSER-COGNITIVE-DDL" => "DOMAIN-MISSINGNESS-4WAY-SCHEMA-BIJECTION-001",
            "HOLD-V82-CRM-INDEX-GC" => "CRM-INDEX-PASS-EVICTION-APOLLO-SAFE-001",
            "HOLD-V82-LEAD-DRAFT-GROUND" => "LEAD-DRAFT-ENTITY-ICP-AND-NO-SELF-IMPERSONATION-001",
            "HOLD-V82-SECRETARY-DIGEST-COMPACT" => {
                "SECRETARY-DIGEST-COMPACT-AND-COMMERCIAL-SCOPE-001"
            }
            "HOLD-V82-DOVECOT24-SIEVE" => "SRV-DOVECOT24-SIEVE-BEFORE-RUNTIME-VERIFY-001",
            "HOLD-V82-TWENTY-MULTI-ENTITY" => "SRV-TWENTY-MULTI-ENTITY-CHANNEL-NO-SILENT-SKIP-001",
            "HOLD-V83-PLAID-REMOVE-DISCONNECT" | "HOLD-V83-GDPR-CRYPTO-SHRED" => {
                "PLAID-UPSTREAM-REMOVE-AND-GDPR-SHRED-001"
            }
            "HOLD-V83-SYNC-NO-PHANTOM" | "HOLD-V83-STATELESS-ESTIMATOR" => {
                "SYNC-NO-PHANTOM-FRESHNESS-AND-STATELESS-ESTIMATOR-001"
            }
            "HOLD-V83-BIOSTAT-UTC-OFFSET" | "HOLD-V83-BIOSTAT-BESSEL-OBS" => {
                "BIOSTAT-UTC-OFFSET-AND-BESSEL-MISSINGNESS-001"
            }
            "HOLD-V81-VAULT-KUBECTL-EXEC" => "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            "HOLD-V81-WORKER-504-PAD" => "EDGE-DO-WEBHOOK-TIMEOUT-BUFFER-AND-BOUNDED-AUDIT-001",
            "HOLD-V81-WORKER-R84-PAD" => "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
            "HOLD-V81-WORKER-R82-PAD" => "EDGE-DO-WEBHOOK-REPLAY-TIMEOUT-AND-ATOB-GUARD-001",
            "HOLD-V81-EBPF-RING-UNSUPERVISED" => {
                "TOKIO-EBPF-RING-SUPERVISED-AND-SPAWN-BLOCKING-NETNS-001"
            }
            "HOLD-V81-STTY-STDIN-ECHO" => "TTY-SECRET-TERMIOS-RAII-AND-TOKEN-ZEROIZE-001",
            "HOLD-V81-PITR-UNIX-SOCKET" => "DR-PITR-TCP-READY-AND-CHECKED-RECOVERY-001",
            "HOLD-V81-TRAEFIK-NO-FLUSH" => "TRAEFIK-STREAMING-FLUSH-AND-SUBSTRATE-NO-CORS-ALL-001",
            "HOLD-V84-SUBSTRATE-HOST-HDR" => "SUBSTRATE-RPC-CORS-NONE-PROXY-AND-HOST-HEADER-001",
            "HOLD-V84-MAIL-ACTIVE-TAUTOLOGY" => "MAIL-AUDIT-ACTIVE-CONTACTS-REPLIED-ONLY-001",
            "HOLD-V84-OSV-SUMMARY-SCRAPE" => "OSV-DELTA-DIRECT-ID-SET-AND-SLUG-PARITY-001",
            "HOLD-V84-ARCHIVE-CHMOD-0600" => "SECRETARY-ARCHIVE-EXISTING-CHMOD-0600-001",
            "HOLD-V84-KUBECTL-DIFF-NOISE" => "SRV-KUBECTL-DIFF-IGNORE-OMITEMPTY-GENERATION-001",
            "HOLD-V85-ANCHOR-TIMEOUT-5S" => "ANCHOR-FINALITY-TIMEOUT-AND-NOMT-NETPOL-BIJECTION-001",
            "HOLD-V85-PROXY-CIDR-BUCKET" => "PROXY-RATELIMIT-CLIENT-IP-ISOLATION-001",
            "HOLD-V85-TWENTY-PASS0-HYGIENE" => "TWENTY-ACTIVE-ROW-PARITY-AND-PASS1-HYGIENE-001",
            "HOLD-V85-EBPF-PGSTEAL-DELTA" => "EBPF-KSWAPD-PGSTEAL-DELTA-AND-WARN-LOG-COOLDOWN-001",
            "HOLD-V86-SECRET-RAW-READ" => "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            "HOLD-V86-EBPF-UNVERIFIED-ELF" => "EBPF-PROBE-ELF64-EM-BPF-VERIFIED-INSTALL-001",
            "HOLD-V86-K8S-IMPLICIT-PROBE-TIMEOUT" | "HOLD-V86-K8S-RPC-PROXY-NO-READY" => {
                "K8S-BLOCKCHAIN-AND-SABLIER-PROBE-READINESS-001"
            }
            "HOLD-V86-CLIPPY-WARN-ONLY" => "WORKSPACE-CLIPPY-DISALLOWED-METHODS-DENY-001",
            "HOLD-V87-PROTOCOL-TAG-SKEW" => "PROTOCOL-NO-SYMLINK-CYCLE-AND-TAG-PARITY-001",
            "HOLD-V87-EXPLORER-ENVFROM" => "K8S-EXPLORER-LEAST-PRIVILEGE-AND-NOMT-KEY-REQUIRED-001",
            "HOLD-V87-WEB-MISSING-WG-CIDR" => "PROXY-CIDR-WEB-API-AND-WG-BIJECTION-001",
            "HOLD-V87-CRM-404-WEDGE" => "CRM-TASK-404-SELF-HEAL-AND-SLUG-AUTORESOLVE-001",
            "HOLD-V87-MAIL-DRIP-GUARD" => "MAIL-DRIP-RECIPIENT-GUARD-AND-AI-NOTE-SANITIZE-001",
            "HOLD-V88-PLAID-WH-JWT-SPLIT" | "HOLD-V88-PLAID-ITEM-REVOKE-SPLIT" => {
                "PLAID-WEBHOOK-JWT-DEDUP-AND-REVOCATION-001"
            }
            "HOLD-V88-GDPR-STAGED-OAUTH" | "HOLD-V88-SETTINGS-DELETE-STUB" => {
                "GDPR-CRYPTO-ERASURE-CLOSURE-001"
            }
            "HOLD-V88-BIOSTAT-OBSERVED-PSI" | "HOLD-V88-BIOSTAT-UTC-GLUCOSE" => {
                "BIOSTAT-OBSERVED-MODALITY-AND-UTC-HORIZON-001"
            }
            "HOLD-V89-PIPE-DEADLOCK" => "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            "HOLD-V89-UNATTESTED-RAW-FD" => "SRV-FD-FSTAT-ZEROIZING-001",
            "HOLD-V89-MAIL-EDGE-TRIGGER" => "SRV-MAIL-TLS-LEVEL-TRIGGERED-001",
            "HOLD-V89-BETA-BLOCKCHAIN-ENV" => "K8S-WORKLOAD-READY-AND-BETA-PARITY-001",
            "HOLD-V89-ADMISSION-GAR-ALLOW" => "K8S-ADMISSION-POLICY-PARITY-001",
            "HOLD-V90-VAULT-EXEC-VERIFIER" => "VAULT-NETNS-HTTP-NO-KUBECTL-EXEC-001",
            "HOLD-V90-ZEROIZING-WRAP-LEAK" => "SECRET-FILE-PREALLOC-ZEROIZING-AND-TRANSIT-TAKE-001",
            "HOLD-V90-BIDIR-PIPE-WAIT-OUTPUT" => "SRV-PIPE-CONCURRENT-STDIN-DRAIN-001",
            "HOLD-V90-DEFAULT-NS-PSA-AUTOMOUNT" => {
                "K8S-VAP-TYPECHECK-CLEAN-AND-SABLIER-STARTED-001"
            }
            "HOLD-V90-SASL-WORLD-READABLE-RACE" => "POSTFIX-SASL-UMASK077-ATOMIC-POSTMAP-001",
            "HOLD-V91-HRANA-EXEC-BATCH-SPLIT" | "HOLD-V91-TRIGGER-NAIVE-SEMI-SPLIT" => {
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-001"
            }
            "HOLD-V91-ANCHOR-ALREADY-200-SPLIT" => {
                "ANCHOR-IDEMPOTENT-ALREADY-ANCHORED-AND-HTTP-SEMANTICS-001"
            }
            "HOLD-V91-SQLD-MIGRATE-NO-LEDGER" => "SQLD-MIGRATION-LEDGER-AND-IDEMPOTENT-ALTER-001",
            "HOLD-V91-TRAEFIK-V3-HEADERSREGEXP-AND-SAN"
            | "HOLD-V91-K8S-DEPRECATED-V1-ENDPOINTS" => {
                "TRAEFIK-V3-DIRECTORY-WATCH-HEADERREGEXP-SAN-AND-ENDPOINTSLICE-001"
            }
            "HOLD-V92-PLAID-QUERY-TOKEN-SPLIT" | "HOLD-V92-PLAID-FAKE-FCRA-USER" => {
                "PLAID-API-NO-QUERY-TOKEN-AND-NO-FAKE-FCRA-USER-001"
            }
            "HOLD-V92-SQLD-NAMESPACE-SPLIT" | "HOLD-V92-GDPR-DP-PSEUDONYM-SPLIT" => {
                "GDPR-SQLD-NAMESPACE-SHARE-DB-AND-DP-PSEUDONYM-001"
            }
            "HOLD-V92-BIOSTAT-PSEUDOREP-SPLIT" | "HOLD-V92-SETTLED-LEDGER-PENDING" => {
                "BIOSTAT-NO-PSEUDOREPLICATION-MASK-ROUNDTRIP-AND-SETTLED-LEDGER-001"
            }
            "HOLD-V93-QUOTA-SURGE-CEILING" => {
                "K8S-QUOTA-SURGE-HEADROOM-AND-SABLIER-FENCE-PARITY-001"
            }
            "HOLD-V93-VAP-HOST-SSH-GAP" => "K8S-VAP-HOST-SSH-CNI-CONFINEMENT-001",
            "HOLD-V93-TRUNCATE-TMP-WRITE" => "FS-SINGLE-ATOMIC-WRITE-NO-TRUNCATE-TMP-001",
            "HOLD-V93-AI-GSD-UNVERIFIED-GAUGE" => {
                "AI-GSD-VERIFIED-METRIC-HONESTY-AND-NOVEL-GATE-001"
            }
            "HOLD-V94-HRANA-STREAM-ERR-FALSE-POS"
            | "HOLD-V94-HRANA-CLEAR-IDLE-SPLIT"
            | "HOLD-V94-RECONNECT-EXEC-BATCH" => {
                "HRANA-ERROR-CLASSIFIER-NO-SQLITE-FALSE-POSITIVE-001"
            }
            "HOLD-V94-HOTPATH-BLIND-ALTER" => "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-001",
            "HOLD-V94-YANKED-SERDE-229" => "CARGO-LOCK-NO-YANKED-SERDE-229-001",
            "HOLD-V95-K8S-SECRET-UNZEROIZED" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V95-SIBLING-MASKED-PIPE" => "SRV-PIPE-PER-FN-NO-SIBLING-MASK-001",
            "HOLD-V95-FILE-CREATE-TMP" => "FS-ATOMIC-TMP-NO-FILE-CREATE-OR-FS-WRITE-001",
            "HOLD-V95-SABLIER-REPLICAS-1" | "HOLD-V95-NETPOL-OMIT-PORTS-VAP" => {
                "K8S-SABLIER-LABEL-AND-NETPOL-EXPLICIT-PORTS-001"
            }
            "HOLD-V95-AI-GSD-TAUTOLOGY" => "AI-GSD-NO-TAUTOLOGICAL-DB-VERIFY-001",
            "HOLD-V96-MCP-EXEC-BATCH" | "HOLD-V96-ADAPTERS-EXEC-BATCH" => {
                "HRANA-NO-EXECUTE-BATCH-AND-TRIGGER-SAFE-DDL-002"
            }
            "HOLD-V96-GLOBAL-STATIC-CONN" | "HOLD-V96-BLIND-ALTER-KILT" => {
                "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-002"
            }
            "HOLD-V96-UPS-NO-FD-CHECK" => "SRV-UPS-FD-ATTESTATION-AND-NOSWAP-001",
            "HOLD-V96-AGENT-SABLIER-WAKE" => "AGENT-DETERMINISTIC-HASH-AND-SABLIER-QUIET-001",
            "HOLD-V97-CL-TE-SMUGGLING" => "HTTP-WIRE-RFC9112-NO-CL-TE-SMUGGLING-001",
            "HOLD-V97-DUAL-STDOUT-STDERR-PIPE" => "SRV-PIPE-DUAL-STDOUT-STDERR-CONCURRENT-001",
            "HOLD-V97-K8S-FROM-LITERAL-ARGV" => "SEC-K8S-NO-FROM-LITERAL-SECRET-ARGV-001",
            "HOLD-V97-FAIL-OPEN-BETA-MIGRATE" => {
                "SRV-DEPLOY-SHARED-CTR-IMPORT-AND-FAIL-CLOSED-MIGRATE-001"
            }
            "HOLD-V97-FILE-CREATE-CHMOD-0600" => "FS-SECRET-ARCHIVE-MODE0600-AT-OPEN-001",
            "HOLD-V97-PROM-MISSING-HELP-TYPE" => "PROM-TEXTFILE-HELP-TYPE-COMPLETENESS-001",
            "HOLD-V98-STAGING-DYNAMIC-SQL"
            | "HOLD-V98-WEB-MISSING-STAGING-PURGE"
            | "HOLD-V98-API-SSOT-STAGING-BYPASS"
            | "HOLD-V98-TURSO-ROTATE-FAILOPEN" => "GDPR-STAGING-AND-SSOT-CLOSURE-001",
            "HOLD-V98-PLAID-PENDING-STRIP"
            | "HOLD-V98-FINWINDOW-PENDING-INCLUDED"
            | "HOLD-V98-PHYSIO-NAN-SWS-SCALE"
            | "HOLD-V98-ENTROPY-DELTAH-PSEUDOCOUNT"
            | "HOLD-V98-PLAID-SYNC-MODIFIED-SKIPPED" => {
                "BIOSTAT-PENDING-NAN-AND-ENTROPY-COHERENCE-001"
            }
            "HOLD-V99-RENAMED-BLIND-ALTER"
            | "HOLD-V99-NONCONST-DEFAULT-ALTER"
            | "HOLD-V99-TX-ALTER-TABLE"
            | "HOLD-V99-STATIC-CONN-POISON" => "NO-RUNTIME-HOTPATH-BLIND-ALTER-TABLE-003",
            "HOLD-V99-SABLIER-HEAL-UNWATERMARKED" | "HOLD-V99-SABLIER-DASH-UNWATERMARKED" => {
                "AGENT-SABLIER-WATERMARK-AND-ZERO-CO-QUIET-001"
            }
            "HOLD-V99-NUT-POLLONLY" => "SRV-NUT-INTERRUPT-MODE-NO-POLLONLY-001",
            "HOLD-V100-ZERO-FILE-CREATE" => "FS-ZERO-FILE-CREATE-MODE-EXPLICIT-001",
            "HOLD-V100-DEK-FD-UNATTESTED" | "HOLD-V100-NETNS-UNZEROIZED-BODY" => {
                "CRYPTO-FD-ATTEST-AND-NETNS-ZEROIZE-001"
            }
            "HOLD-V100-OPENMETRICS-INTERLEAVED" => "PROM-OPENMETRICS-NO-INTERLEAVED-FAMILIES-001",
            "HOLD-V100-WAL-KUBECTL-NO-TIMEOUT" => "SRV-WAL-DR-KUBECTL-EXEC-TIMEOUT-001",
            "HOLD-V100-GZIP-FIXED-TRUNC" => "FS-GZIP-NO-SILENT-TRUNCATION-001",
            "HOLD-V101-ZERO-FS-WRITE" => "FS-PROD-ZERO-RAW-FS-WRITE-001",
            "HOLD-V101-TCP-SYNC-UNCHECKED" => "NET-TCP-SYNC-CHECKED-TIMEOUT-AND-CAP-001",
            "HOLD-V101-PSI-CMD-INVERSION" => "PSI-ASYNC-SHEDDER-NO-BLOCKING-CMD-INVERSION-001",
            "HOLD-V101-UDEV-START-NOOP" => "SRV-UDEV-PARITY-AND-NUT-RESTART-001",
            "HOLD-V101-PROM-VALIDATOR-SKIP" => "PROM-COMMON-VALIDATOR-WIRED-001",
            "HOLD-V102-SRV-BLIND-ALTER" | "HOLD-V102-AGENT-BLIND-ALTER" => {
                "SQLITE-NO-UNGUARDED-ALTER-TABLE-ALL-PALLETS-001"
            }
            "HOLD-V102-CRM-CLEANUP-ORPHAN" | "HOLD-V102-CRM-PATCH-400" => {
                "AGENT-CRM-PATCH-STALE-ID-AND-LINKED-CLEANUP-001"
            }
            "HOLD-V102-IMAP-ROLE-BYPASS" | "HOLD-V102-IMAP-UNDELETED-SKIP" => {
                "AGENT-IMAP-RFC3501-ANSWERED-UNDELETED-AND-ROLE-SCOPE-001"
            }
            "HOLD-V102-LOCK-SERDE-JSON-154" => {
                "CARGO-LOCK-MIN-SAFE-SERDE-AND-SBOM-SIBLING-BIJECTION-001"
            }
            "HOLD-V103-DP-PEPPER-FALLBACK"
            | "HOLD-V103-SSOT-FK-SKIP-ERROR"
            | "HOLD-V103-CERT-BEFORE-STAGING" => "GDPR-FK-SAFE-SSOT-AND-FAIL-CLOSED-001",
            "HOLD-V103-HOTPATH-SYNC-DDL" => "HOTPATH-UNCACHED-DDL-001",
            "HOLD-V103-BESSEL-BIASED-POP" | "HOLD-V103-ENTROPY-BITS-IN-DOCAS" => {
                "BIOSTAT-DIMENSIONAL-BESSEL-AND-MM-ENTROPY-001"
            }
            "HOLD-V103-CARGO-AIS-BRAND-BLEED" => "CLEAN-SEP-CARGO-MANIFEST-AND-TEST-ISOLATION-001",
            "HOLD-V104-EBPF-PID-TGID-SWAP" => "EBPF-PID-TGID-BITLAYOUT-AND-RING-DROPS-001",
            "HOLD-V104-EDGE-DO-REENTRANCY" => "EDGE-DO-FETCH-REENTRANCY-GUARD-001",
            "HOLD-V104-SSHD-NO-ROLLBACK" => "SRV-SSHD-LOCKDOWN-ATOMIC-ROLLBACK-001",
            "HOLD-V104-AI-GSD-UNTIMED-CMD" => "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            "HOLD-V104-CT-EQ-BRACE-PAD" => "SRV-CT-EQ-FIXED-DIGEST-001",
            "HOLD-V105-DID-ZERO-FALLBACK" => "CRYPTO-DERIVE-DID-KEYPAIR-FAIL-CLOSED-ZEROIZE-001",
            "HOLD-V105-GDPR-SHADOW-GAP" | "HOLD-V105-AUX-DB-LEGACY" => {
                "GDPR-MIGRATION-SHARED-TABLE-CLOSURE-AND-SHADOW-VAULT-001"
            }
            "HOLD-V105-MERCHANT-DIV-RAW" => {
                "BIOSTAT-MERCHANT-DIVERSITY-OUTFLOW-MM-AND-SINGLE-LOCKFILE-001"
            }
            "HOLD-V105-OSV-TAKE48-SHIFT" | "HOLD-V105-SBOM-PREFILTER-CAP" => {
                "AGENT-OSV-UNTRUNCATED-WATERMARK-TOTAL-ORDER-AND-FULL-SBOM-001"
            }
            "HOLD-V106-GDPR-NONATOMIC-FK" | "HOLD-V106-GDPR-RAW-CERT-UID" => {
                "GDPR-ATOMIC-TX-FK-CLOSURE-AND-PSEUDONYM-CERT-001"
            }
            "HOLD-V106-JWT-SHRED-BYPASS" | "HOLD-V106-OPFS-NO-CLEARSITE" => {
                "AUTH-SHREDDED-JWT-REJECT-AND-CLEAR-SITE-DATA-001"
            }
            "HOLD-V106-DOCAS-LAMBDA-CANCEL" => {
                "BIOSTAT-DOCAS-INNOVATION-AND-CATEGORY-PRECEDENCE-001"
            }
            "HOLD-V106-GTT-NONSTRICT-DDL" => "HOTPATH-STRICT-DDL-AND-CACHED-SCHEMA-ENSURE-001",
            "HOLD-V106-SIM-BRAND-BLEED" => {
                "CLEAN-SEP-ALL-FOUNDATIONS-MANIFEST-AND-SRC-BIJECTION-001"
            }
            "HOLD-V107-CONST-SECRET-READ" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V107-ALERT-CRIT-FLOOD" => "ALERT-BRIDGE-CRIT-DEDUP-0600-AND-BOUNDED-STEWARD-001",
            "HOLD-V107-SQLITE-NO-BATCH" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V107-SMART-ID5-BLIND" => "HW-RELIABILITY-SMART-REALLOC-AND-UNCORRECT-001",
            "HOLD-V107-WORM-SIZE-SKIP" => "DR-CLOUD-WORM-RESPONSE-INTEGRITY-001",
            "HOLD-V107-VERIFY-FAIL-OPEN" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V108-LOOP-SECRET-READ" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V108-PROMOTER-SQLITE-RAW" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V108-VERIFY-HW-FAIL-OPEN" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V108-DR-MODE-0777" | "HOLD-V108-DR-GUNZIP-UNBOUNDED" => {
                "FS-ZERO-WORLD-WRITABLE-AND-BOUNDED-GUNZIP-001"
            }
            "HOLD-V108-SSD-NO-STREAK" | "HOLD-V108-UPS-UNTIMED-SYSCTL" => {
                "DISK-HEALER-SSD-PROBE-STREAK-AND-UPS-BOUNDED-001"
            }
            "HOLD-V108-CF-UNTIMED-NODE" => "CF-DEPLOY-WORKER-BOUNDED-NODE-TEST-001",
            "HOLD-V109-TLS-KEY-UNZEROIZED"
            | "HOLD-V109-IMDS-TOKEN-PLAIN"
            | "HOLD-V109-SASL-PLAIN-VEC" => "CRYPTO-PRIVATE-KEY-AND-IMDS-TOKEN-ZEROIZE-001",
            "HOLD-V109-DOCKER-SECRET-ARGV" => "PROC-NO-SECRET-ENV-IN-DOCKER-ARGV-001",
            "HOLD-V109-GPU-SMI-UNTIMED" | "HOLD-V109-GPU-TOKEN-PLAIN" => {
                "GPU-GOVERNOR-SMI-TIMEOUT-AND-TOKEN-ZEROIZE-001"
            }
            "HOLD-V109-HOST-OPS-UNTIMED" | "HOLD-V109-PROM-RELOAD-UNCHECKED" => {
                "HOST-OPS-BOUNDED-KUBECTL-AND-CHECKED-RELOAD-001"
            }
            "HOLD-V110-OTP-ZERO-FALLBACK" => "CRYPTO-NO-ZERO-KEY-FALLBACK-ALL-SURFACES-001",
            "HOLD-V110-EMBED-JWT-UNSHREDDED" | "HOLD-V110-WEB-SHRED-FAILOPEN" => {
                "GDPR-SHADOW-NAMESPACE-SHRED-STAGING-AND-EMBED-JWT-001"
            }
            "HOLD-V110-MERCHANT-COLLINEAR" => "BIOSTAT-ORTHOGONAL-MERCHANT-VS-CATEGORY-ENTROPY-001",
            "HOLD-V110-OSV-DELTA-BLIND" => {
                "AGENT-OSV-DELTA-FIRST-HYDRATION-AND-AFFECTED-SEVERITY-001"
            }
            "HOLD-V111-UDEV-0666" | "HOLD-V111-UDEV-NO-TRIGGER" => {
                "UDEV-ZERO-WORLD-WRITABLE-DEVICE-MODE-001"
            }
            "HOLD-V111-HTTP-WIRE-SECRET" | "HOLD-V111-CAPSULE-PLAIN-READ" => {
                "CRYPTO-HTTP-SECRET-WIRE-ZEROIZE-001"
            }
            "HOLD-V111-K3S-SECRET-JSON" => "SRV-SECRET-SINK-ZEROIZING-TOTALITY-001",
            "HOLD-V111-SQLITE-WRAPPER" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V111-SUBPROC-UDEVADM" | "HOLD-V111-DR-HELPERS-UNTIMED" => {
                "SUBPROC-CRITICAL-OPS-AND-DR-BOUNDED-001"
            }
            "HOLD-V111-PITR-WAL-NO-0700" => "DR-PITR-WAL-STAGE-0700-AND-RAII-GUARD-001",
            "HOLD-V112-GDPR-ALIAS-GAP" => "GDPR-PROFILE-EQUIV-CLASS-CLOSURE-001",
            "HOLD-V112-MCP-SHRED-BYPASS" | "HOLD-V112-MCP-TWO-TX-DP" => {
                "MCP-SHREDDED-VAULT-REJECT-AND-SINGLE-TX-DP-001"
            }
            "HOLD-V112-SECRET-SLICE-CTEQ" => "CRYPTO-FIXED-DIGEST-SECRET-COMPARE-001",
            "HOLD-V112-CAUSAL-GCOMP-VAR" => "BIOSTAT-CAUSAL-BACKDOOR-AND-GCOMP-TOTAL-VAR-001",
            "HOLD-V112-SIM-APP-BRAND" => "CLEAN-SEP-SIM-APP-MANIFEST-AND-AIS-PRECOMMIT-001",
            "HOLD-V113-SYSTEMD-NO-TIMEOUT" | "HOLD-V113-MAIL-CERT-EROFS" => {
                "SYSTEMD-ONESHOT-TIMEOUT-AND-STRICT-RWPATHS-001"
            }
            "HOLD-V113-HTTP-SYNC-ZEROIZE" => "CRYPTO-SYNC-HTTP-ZEROIZE-AND-COMMON-SSOT-001",
            "HOLD-V113-FAULT-UNBOUNDED-CMD" => "FAULT-PATH-BOUNDED-SUBPROC-AND-LOCK-001",
            "HOLD-V113-UPS-ZOH-DROP" => "TELEMETRY-UPS-ZOH-AND-SABLIER-DIFF-001",
            "HOLD-V113-VERIFY-RAW-CMD" => "VERIFY-NO-FAIL-OPEN-RAW-COMMAND-001",
            "HOLD-V113-AI-GSD-RAW-CMD" => "AI-GSD-BOUNDED-SUBPROCESS-HELPERS-001",
            "HOLD-V114-UNSUB-GET-MUTATES" => "EMAIL-NURTURE-RFC8058-ONECLICK-AND-GET-SAFE-001",
            "HOLD-V114-NURTURE-BYPASS-HITL" => {
                "EMAIL-NURTURE-SUBDOMAIN-HITL-AND-DELIVERABILITY-GATE-001"
            }
            "HOLD-V114-LEAD-NAME-AS-EMAIL" => {
                "LEAD-ENTITY-RESOLUTION-AND-NURTURE-EMAIL-PROPAGATION-001"
            }
            "HOLD-V114-BREVO-EDGE-PARITY" => "SRV-BREVO-SUBDOMAIN-CF-ZONE-AND-EDGE-PARITY-001",
            "HOLD-V115-NURTURE-BURN-RETRY" => "NURTURE-OUTBOX-RATE-DEFER-AND-HALT-001",
            "HOLD-V115-FELLEGI-SELF-DOMAIN" => "LEAD-FELLEGI-DOMAIN-AND-VERIFIED-NURTURE-001",
            "HOLD-V115-RFC2047-QUOTED-HDR" => "EMAIL-RFC2047-7BIT-AND-CADENCE-CAP-001",
            "HOLD-V115-EDGE-UNSUB-BURST" => "EDGE-RFC8058-ONECLICK-BUFFER-AND-PUBLIC-NO-BURST-001",
            "HOLD-V116-PROMOTER-SHARE2-RESP" | "HOLD-V116-HTTP-HDR-SECRET-PLAIN" => {
                "CRYPTO-HTTP-SERVER-SECRET-BUFFER-ZEROIZE-001"
            }
            "HOLD-V116-DAEMON-NOSWAP-MISSING" => "SYSTEMD-CONTROL-PLANE-NOSWAP-001",
            "HOLD-V116-ASYNC-TOKIO-CMD-UNTIMED" | "HOLD-V116-SHELL-CHOWN" => {
                "ASYNC-DAEMON-BOUNDED-SUBPROC-AND-STDLIB-FS-001"
            }
            "HOLD-V116-WAL-SQLITE-UNTIMED" => "SQLITE-CLI-ISOLATED-HOME-AND-BATCH-001",
            "HOLD-V116-PROM-UPS-BLIND" => "PROM-UPS-REACHABILITY-AND-KUBELET-SYNC-RELOAD-001",
            "HOLD-V117-EXTRACTED-CRATE-DUP" => "CLEAN-SEP-NO-EXTRACTED-CRATE-REDUPLICATION-001",
            "HOLD-V117-CHOKEPOINT-SHRED-BYPASS" | "HOLD-V117-ASYNC-ORCH-SHRED-GAP" => {
                "GDPR-VAULT-CHOKEPOINT-AND-ASYNC-SHRED-001"
            }
            "HOLD-V117-BROWSER-IDB-UNSCOPED" => {
                "LOCAL-FIRST-USER-SCOPED-CURSORS-AND-SHRED-HALT-001"
            }
            "HOLD-V117-META-COCHRAN-QI-GAP" => "BIOSTAT-META-DL-HEDGES-AND-COCHRAN-QI-001",
            "HOLD-V118-BREVO-PUT-MISSING" => "BREVO-WEBHOOK-WIRE-SNAKE-CASE-AND-IDEMPOTENT-PUT-001",
            "HOLD-V118-REPLY-HALT-OR-OPTOUT-BYPASS" => {
                "NURTURE-BIDIRECTIONAL-OPTOUT-AND-BARE-EMAIL-REPLY-HALT-001"
            }
            "HOLD-V118-POSTFIX-NO-SENDER-SASL" => {
                "CLEAN-SEP-ENRICH-NO-HARDCODED-ENTITY-AND-POSTFIX-SENDER-SASL-001"
            }
            "HOLD-V118-FELLEGI-ASYM-SUBDOMAIN" => {
                "LEAD-FELLEGI-NO-DOMAIN-ECHO-AND-WORD-BOUNDARY-ICP-001"
            }
            "HOLD-V118-SUBDOMAIN-DNS-UNVERIFIED" => {
                "RFC8058-ONECLICK-BODY-INTENT-AND-SUBDOMAIN-DNS-VERIFY-001"
            }
            "HOLD-V119-UNIVERSAL-CRATE-SUBPROC" => "SUBPROC-UNIVERSAL-CRATES-BOUNDED-001",
            "HOLD-V119-UNIVERSAL-FS-SHELLOUT" => "FS-NO-SHELLOUT-UNIVERSAL-001",
            "HOLD-V119-SECRET-JSON-DOM-LEAK" => "CRYPTO-SECRET-JSON-DOM-ZEROIZE-001",
            "HOLD-V119-PROM-VMSWAP-PARITY" => "PROM-PROTECTED-VMSWAP-PARITY-001",
            "HOLD-V119-STEWARD-GROUNDING-AND-CAT" => {
                "STEWARD-DETERMINISTIC-GROUNDING-AND-DEDUP-001"
            }
            "HOLD-V120-PHANTOM-AGENT-HOST" => "CLEAN-SEP-NO-PHANTOM-AGENT-SUBDOMAINS-001",
            "HOLD-V120-EDGE-PUBLIC-STATELESS-LOOP" => {
                "EDGE-AGENT-PUBLIC-PATHS-NO-STATELESS-LOOP-001"
            }
            "HOLD-V120-TWILIO-STATIC-HOST" => "TWILIO-WEBHOOK-HOST-AWARE-HMAC-001",
            "HOLD-V120-STAGE24-UNSUPPRESSED" => {
                "NURTURE-STAGE24-SUPPRESSION-AND-TWENTY-OPTOUT-SYNC-001"
            }
            "HOLD-V120-MEETING-NO-ENTITY-GUARD" => "CELL-STORE-MEETING-ENTITY-GUARD-001",
            "HOLD-V120-BANDIT-TWO-STAGE-GATE" => "BANDIT-SEQ-PERM-SUPERUNIFORM-AND-FDR-COUNT-001",
            "HOLD-V120-SOCIAL-IG-NO-READY-POLL" => "SOCIAL-PUBLISH-URL-SAFE-CLIP-AND-IG-READY-001",
            "HOLD-V120-SWEEPS-RETIRED-REPO-OR-DMARC" => {
                "CLEAN-SEP-SWEEPS-KEYRING-AND-ACTIVE-REPOS-001"
            }
            "HOLD-V121-VAULT-BACKUP-AAD" => "CLIENT-VAULT-BACKUP-AAD-AND-ALLOWLIST-001",
            "HOLD-V121-VOTE-LEN-MIN" | "HOLD-V121-BLOCKCHAIN-NO-NBF" => {
                "SATELLITE-AUTH-CT-DIGEST-AND-RFC8725-001"
            }
            "HOLD-V121-AB-SHRUNK-FAMILY" | "HOLD-V121-CV-EXPLAINED-CLAMP" => {
                "BIOSTAT-AB-MULTIARM-HOLM-AND-CV-METRICS-001"
            }
            "HOLD-V122-GOV-STATE-ARRAY-ONLY" | "HOLD-V122-GOV-COLD-SLEW-AND-DENIALS" => {
                "GOV-STATE-JSON-CONTRACT-AND-PER-LANE-SLEW-001"
            }
            "HOLD-V122-COMMON-SSOT-DRIFT" => "CLEAN-SEP-COMMON-PRIMITIVES-SSOT-001",
            "HOLD-V122-ZEROIZING-DERIVE-DEBUG" => "CRYPTO-NO-DERIVE-DEBUG-ON-ZEROIZING-STRUCT-001",
            "HOLD-V122-BEARER-PARTIAL-CMP-AND-GSD-PHASE" => {
                "CRYPTO-DR-CREDS-BEARER-TOTAL-CMP-AND-GSD-PHASE-001"
            }
            "HOLD-V123-TOOLCHAIN-COMPONENTS" => "RUST-WORKSPACE-TOOLCHAIN-COMPONENTS-001",
            "HOLD-V123-ORG-SAT-AND-ENRICH" => "CLEAN-SEP-ORG-SAT-AND-ENRICH-ENTITY-001",
            "HOLD-V123-IMAP-SIEVE-BIJECTION" => "IMAP-HEADER-SIEVE-BIJECTION-001",
            "HOLD-V123-OPENALEX-FAILCLOSED" => "AGENT-OPENALEX-FAILCLOSED-DISAMBIG-001",
            "HOLD-V123-STAT-INEQUALITY-SIGN" => "AI-CLAIM-STAT-INEQUALITY-AND-SIGN-001",
            "HOLD-V123-LINKEDIN-REDDIT-STRIPE-MRR" => {
                "MCP-LINKEDIN-UGC-REDDIT-REFRESH-AND-STRIPE-NET-MRR-001"
            }
            "HOLD-V124-REVERSE-DAG-SIM-CARGO" => "CLEAN-SEP-9REPO-REVERSE-DAG-AND-GHOST-DIR-001",
            "HOLD-V124-SW-AUTH-API-CACHE" | "HOLD-V124-LOGOUT-CACHE-SKIP" => {
                "SW-NO-AUTHENTICATED-API-CACHE-AND-LOGOUT-PURGE-001"
            }
            "HOLD-V124-AUTH-REDIRECT-MASKS-410" | "HOLD-V124-VAULT-WRITER-UNSHREDDED" => {
                "GDPR-API-SHRED-410-AND-VAULT-WRITER-GATE-001"
            }
            "HOLD-V124-STRATIFIED-UNBOUNDED" | "HOLD-V124-OUTLIERS-PARTIAL-CMP" => {
                "BIOSTAT-CV-STRATIFIED-BOUNDS-META-R2-AND-FINITE-OUTLIERS-001"
            }
            "HOLD-V125-COMMON-ATOMIC-SHA-SSOT" => {
                "CLEAN-SEP-COMMON-ATOMIC-WRITE-AND-SHA256-SSOT-001"
            }
            "HOLD-V125-UPS-NO-SETTLE-OR-UDEV-START" | "HOLD-V125-BIDIR-UDEV-PARITY" => {
                "UPS-NUT-SETTLE-BEFORE-RESTART-AND-BIDIR-UDEV-001"
            }
            "HOLD-V125-GSD-VERIFIED-WIPED" => "AI-GSD-DB-SANDBOX-VERIFIED-PERSISTENCE-001",
            "HOLD-V125-COOLER-RED-AND-PROM-SYMPTOMS" => {
                "STEWARD-HUE-OPTIONAL-ETC-FALLBACK-AND-PROM-SYMPTOMS-001"
            }
            "HOLD-V126-STAGE-DIR-NO-CREATE-DIR-ALL" => {
                "FS-STAGE-DIR-ATOMIC-0700-NO-CREATE-DIR-ALL-001"
            }
            "HOLD-V126-FD-OR-SHA256-SSOT-DRIFT" => "CLEAN-SEP-FD-ATTEST-AND-SHA256-COMMON-SSOT-001",
            "HOLD-V126-STEWARD-CAT-OR-NO-DEDUP" => {
                "STEWARD-ALERT-CANONICAL-DEDUP-AND-SHORT-ISO-001"
            }
            "HOLD-V126-REQWEST-ERR-URL-LEAK" | "HOLD-V126-REQWEST-MATCH-URL-LEAK" => {
                "REQWEST-UNIVERSAL-SRV-WITHOUT-URL-001"
            }
            "HOLD-V127-AI-SLOT-FLOOR-OR-TOOLS" => "AI-LOCAL-TOOL-COMPACT-AND-SLOT-FLOOR-001",
            "HOLD-V127-OPENDKIM-OMIT-UNSUB" => "MAIL-RFC8058-OPENDKIM-UNSUB-AND-SUBDOMAIN-SIGN-001",
            "HOLD-V127-GITHUB-404-OR-NXDOMAIN" => "CLEAN-SEP-GITHUB-REPO-SSOT-NO-404-SLUGS-001",
            "HOLD-V127-EDGE-REPLAY-PREFLIGHT" => "EDGE-REPLAY-SECRET-DEPLOY-PREFLIGHT-001",
            "HOLD-V127-SABLIER-WAKE-OR-DRAFT" => "AGENT-SABLIER-WAKE-AND-DRAFT-HYGIENE-001",
            "HOLD-V128-UNIVERSAL-SSOT-FLOCK-OR-SHA" => {
                "CLEAN-SEP-UNIVERSAL-COMMON-SSOT-CLOSURE-001"
            }
            "HOLD-V130-ANCHOR-BOLA-OR-APIKEY" => "BLOCKCHAIN-ANCHOR-BOLA-AND-APIKEY-CLAIMS-001",
            "HOLD-V130-SHRED-FAILOPEN-OR-503" => {
                "DATAPLANE-SHRED-FAILCLOSED-AND-503-DISTINCTION-001"
            }
            "HOLD-V130-BROWSER-CURSOR-OR-DRAFT" => {
                "BROWSER-STORAGE-SCOPED-CURSORS-AND-NO-PII-LOCALSTORAGE-001"
            }
            "HOLD-V130-BIOSTAT-STABILITY-OR" => "BIOSTAT-STABILITY-ODDSRATIO-AND-SOBOL-MISSING-001",
            "HOLD-V130-SYNC-FOUNDATIONS-SKIP" => "FOUNDATION-SYNC-PARITY-NO-SKIP-001",
            "HOLD-V131-SUBSTRATE-UNBOUNDED-CACHE" => {
                "K8S-SUBSTRATE-BOUNDED-TRIE-WASM-AND-ARENA-001"
            }
            "HOLD-V131-DO-WATCHDOG-NO-RETENTION" => {
                "EDGE-DO-WATCHDOG-DLQ-RETENTION-NO-ALARM-STARVATION-001"
            }
            "HOLD-V131-SMART-ATTEST-UNCHECKED" => {
                "DISK-SMART-ATTEST-FAILCLOSED-SCRUB-AND-MONOTONIC-001"
            }
            "HOLD-V131-FS-NOFOLLOW-OR-RECREATE" => {
                "FS-NOFOLLOW-APPEND-DB-AND-RECREATE-0600-SSOT-001"
            }
            "HOLD-V132-DIDKEY-SYMMETRIC-OR-RAW" => "CRYPTO-DIDKEY-CURVE-AND-ASYMMETRIC-VERIFY-001",
            "HOLD-V132-SQLD-NO-HRANA-NS" => "SQLD-HRANA-NAMESPACE-PROVISION-AND-PIPELINE-001",
            "HOLD-V132-CRM-STRING-OR-BLIND-TOMBSTONE" => {
                "CRM-TIER-SELECT-AND-2XX-TOMBSTONE-GUARD-001"
            }
            "HOLD-V132-MIDNIGHT-ZERO-ROLLUP" => "REPORT-ROLLUP-TRAILING-24H-NO-MIDNIGHT-ZERO-001",
            "HOLD-V132-CSP-UNSAFE-INLINE-OR-SFS" => "UI-STRICT-CSP-NO-UNSAFE-INLINE-001",
            "HOLD-V132-SUBSTRATE-VALIDATOR-ALIAS" => {
                "K8S-SUBSTRATE-OBSERVER-NO-VALIDATOR-ALIAS-001"
            }
            "HOLD-V132-POSTFIX-HEADER-CHECKS" => "MAIL-POSTFIX-SMTP-HEADER-CHECKS-NO-CLOBBER-001",
            "HOLD-V133-PLAID-RETIRED-OR-UNCONSENTED" => {
                "INTEGRATION-PLAID-RETIRED-ENV-AND-CONSENT-001"
            }
            "HOLD-V133-KALSHI-NO-ED25519" => "INTEGRATION-KALSHI-ED25519-AND-FP-CONTRACT-001",
            "HOLD-V133-OAUTH-REFRESH-GAP" => "INTEGRATION-OAUTH-REFRESH-ORCHESTRATOR-PARITY-001",
            "HOLD-V133-WEARABLE-NO-ENVELOPE" => "INTEGRATION-WEARABLE-DOMAIN-ENVELOPE-001",
            "HOLD-V133-ANDROID-HC-MANIFEST" => {
                "INTEGRATION-ANDROID-HEALTHCONNECT-MANIFEST-PARITY-001"
            }
            "HOLD-V134-HOST-ETC-OR-SYSTEMD-DUAL-ENV" => {
                "CLEAN-SEP-HOST-ETC-RESOLVER-AND-SYSTEMD-DUAL-ENV-001"
            }
            "HOLD-V134-ZEROIZE-UNZEROIZED-INTERMEDIATE" => {
                "CRYPTO-ZEROIZE-PROVENANCE-NO-UNZEROIZED-INTERMEDIATE-001"
            }
            "HOLD-V134-BIN-RECREATE-OR-DOTENV-SSOT" => {
                "CLEAN-SEP-DOTENV-AND-BIN-RECREATE-COMMON-SSOT-001"
            }
            "HOLD-V134-NUT-SIGUSR1-OR-FLIPPER-RACE" => {
                "UPS-NUT-TRY-RESTART-AND-FLIPPER-GATEKEEPER-FLOCK-001"
            }
            "HOLD-V135-SQLD-WIRE-HOST-OR-ADMIN" => "SQLD-WIRE-HOST-HEADER-AND-ADMIN-PORT-001",
            "HOLD-V135-DR-ZAPLIT-SQLD-OMIT" => "DR-BACKUP-ALL-ENTITY-SQLD-STORES-001",
            "HOLD-V135-INGRESS-APP-ZAPLIT-WILDCARD" => {
                "INGRESS-APP-ZAPLIT-PATH-ALLOWLIST-AND-TENANT-PIN-001"
            }
            "HOLD-V135-CRM-PERSISTENT-JOIN" => "CRM-TIER-PERSISTENT-JOIN-AND-ORPHAN-LINK-001",
            "HOLD-V135-CF-DEPLOY-NO-REPLAY-SYNC" => "CF-WORKER-DEPLOY-SYNCS-EDGE-REPLAY-SECRET-001",
            "HOLD-V135-MAIL-DEAD-HAPROXY-RELAY" => "MAIL-NO-DEAD-HAPROXY-SMTP-RELAY-001",
            "HOLD-V136-SCALE-SQLD-OR-CLOUDFLARED-OR-SKMEM" => {
                "SCALE-SQLD-ACTIVE-NS-CLOUDFLARED-GOMEMLIMIT-AND-SKMEM-001"
            }
            "HOLD-V136-UDEV-BIND-MODE-CLOBBER" => {
                "UDEV-USB-NO-BIND-MODE-CLOBBER-ACTION-NOT-REMOVE-001"
            }
            "HOLD-V136-EVE-DB-CACHE-OR-SYNC-VERIFY" => {
                "K8S-SUBSTRATE-OBSERVER-DB-CACHE-AND-SYNC-VERIFY-001"
            }
            "HOLD-V136-COMMON-TIME-OR-CT-ZEROIZE" => {
                "CLEAN-SEP-COMMON-TIME-NO-WAL-REEXPORT-AND-CT-ZEROIZE-001"
            }
            "HOLD-V137-SYNC-DISCOVER-ACCOUNTS" => "SYNC-DISCOVER-SHARED-DB-BROWSER-TABLE-001",
            "HOLD-V137-VAULT-REVOKE-PARTIAL" => {
                "SECURITY-VAULT-REVOKE-COMPLETE-CIPHERTEXT-ZEROIZE-001"
            }
            "HOLD-V137-OAUTH-SANDBOX-HARDCODED" => {
                "INTEGRATION-OAUTH-HARDCODED-SANDBOX-TOKEN-URL-001"
            }
            "HOLD-V137-BIOSTAT-R2-CLAMP" => "BIOSTAT-OUT-OF-SAMPLE-R2-LOWER-CLAMP-001",
            "HOLD-V137-BIOSTAT-KENDALL-UNTIED" => "BIOSTAT-KENDALL-TAU-UNTIED-VARIANCE-001",
            "HOLD-V138-SELFHOST-PREBUILT-OR-SQLD-UNAUTH" => {
                "SELFHOST-COMPOSE-MULTISTAGE-AND-SQLD-AUTH-001"
            }
            "HOLD-V138-FRESHPROTOCOL-NS-COLLISION" => {
                "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001"
            }
            "HOLD-V138-FRESHPROTOCOL-SILENT-RECONCILE" => {
                "FRESHPROTOCOL-USERDB-NAMESPACE-COLLISION-AND-BACKUP-001"
            }
            "HOLD-V139-LEGACY-STAGING-MOD" => "CLEAN-SEP-NO-LEGACY-TOPLEVEL-STAGING-DIR-001",
            "HOLD-V139-MCP-ANALYTICS-MISSING" => "MCP-CATEGORY-SCHEMA-VALIDATOR-PARITY-001",
            "HOLD-V139-OAUTH-UPSERT-UNSHREDDED" => "GDPR-VAULT-OAUTH-UPSERT-SHRED-GATE-001",
            "HOLD-V139-ANDROID-FEDERATED-BRIDGE" => {
                "ANDROID-WEBVIEW-FIRST-PARTY-BRIDGE-AND-FRAME-ORIGIN-001"
            }
            "HOLD-V139-JS-OPEN-REDIRECT" => "JS-OPEN-REDIRECT-SAME-ORIGIN-GUARD-001",
            "HOLD-V139-FDR-POST-FILTER" => "BIOSTAT-FDR-PRE-FILTER-FAMILY-SIZE-001",
            "HOLD-V139-BCA-DENOM-OR-RANK-TIE" => "BIOSTAT-BCA-DENOM-SIGN-AND-EXACT-RANK-TIES-001",
            "HOLD-V139-CHI2-ROUND-OR-TTEST-NORM" => {
                "BIOSTAT-EXACT-GAMMA-CHI2-AND-TTEST-POWER-DF-001"
            }
            "HOLD-V140-SQLD-ADMIN-OR-NETPOL" => {
                "SQLD-MULTI-ENTITY-ADMIN-AUTH-AND-NETPOL-ISOLATION-001"
            }
            "HOLD-V140-SQLD-85PCT-CGROUP-OR-LEAN" => {
                "SCALE-SQLD-85PCT-CGROUP-ENVELOPE-AND-LEAN-THEOREM18-001"
            }
            "HOLD-V140-TIME-ISO-OR-STAMP-SSOT" => {
                "CLEAN-SEP-UNIVERSAL-UNIX-TIME-ISO-AND-SQLITE-STAMP-SSOT-001"
            }
            "HOLD-V140-DUAL-L4-UDEV-OR-DAC" => {
                "RELIABILITY-DUAL-CLOUD-L4-UDEV-DOMAIN-SEP-AND-ETC-DAC-001"
            }
            "HOLD-V141-DID-SEED-DR-OMIT" => "DR-ENCLAVE-DID-SEED-3TIER-BACKUP-001",
            "HOLD-V141-ZAPLIT-UI-DOM-OR-KEYRING" => {
                "ZAPLIT-CONTROL-PLANE-TENANT-DOM-NOSTORE-AND-KEYRING-001"
            }
            "HOLD-V141-ZAPLIT-TELEMETRY-OR-COMPOSE" => {
                "TELEMETRY-ZAPLIT-FINALITY-AND-SELFHOST-SQLD-BOUNDS-001"
            }
            "HOLD-V141-ZAPLIT-CLEANUP-OR-DLQ-IPV6" => {
                "CLEAN-SEP-ZAPLIT-DLQ-IPV6-DOCKERFILE-VARIANT-AND-NO-N8N-MON-001"
            }
            "HOLD-V142-ENV-SECRET-ZEROIZE" => "CRYPTO-ENV-SECRET-ZEROIZING-WORKSPACE-WIDE-001",
            "HOLD-V142-STORAGE-ENDURANCE-MEMHIGH" => {
                "STORAGE-ENDURANCE-PG-ARCHIVE-SQLD-LOG-AND-PG-MEMHIGH-001"
            }
            "HOLD-V142-PROMOTER-MULTI-NS-METASTORE" => {
                "DR-PROMOTER-MULTI-NAMESPACE-METASTORE-AND-PG-OFFSET-001"
            }
            "HOLD-V142-SQLD-ADMIN-BASIC-AUTH" => "SQLD-ADMIN-API-BASIC-AUTH-CONTRACT-001",
            "HOLD-V143-APOLLO-UNLOCKED-QUOTA" => "APOLLO-CREDIT-CAP-IMMEDIATE-TX-FAILCLOSED-001",
            "HOLD-V143-DR-VERIFY-SKIP-RESTORE" => {
                "DR-ENCLAVE-STATE-BIJECTIVE-RESTORE-AND-SAFE-TAG-001"
            }
            "HOLD-V143-FORMS-RAW-JSON" => "CLEAN-SEP-ZAPLIT-FORMS-SSOT-AND-SAFE-JSON-001",
            "HOLD-V143-CLOUDRUN-PROJECT-IAM" => {
                "CLOUDRUN-PER-SECRET-IAM-HCL-VALID-AND-CI-SCRIPTS-001"
            }
            "HOLD-V144-PER-NS-JWT-OR-FAILBACK" => {
                "DR-SQLD-PER-NAMESPACE-JWT-AND-FAILBACK-EXPORT-001"
            }
            "HOLD-V144-HRANA-BATON-HEAL" => "SQLD-HRANA-BATON-UNFENCE-AND-SELF-HEAL-001",
            "HOLD-V144-REDIS-OR-DOCUMENSO-JOB" => {
                "DB-REDIS-NO-DUAL-RDB-AOF-AND-DOCUMENSO-JOB-INDEX-001"
            }
            "HOLD-V144-BARE-GET-NAMESPACE" => {
                "SQLD-ADMIN-API-VALID-ROUTES-NO-BARE-GET-NAMESPACE-001"
            }
            "HOLD-V145-IOS-FEDERATED-BRIDGE" => {
                "IOS-WEBVIEW-FIRST-PARTY-ORIGIN-AND-ASYNC-BRIDGE-001"
            }
            "HOLD-V145-JS-DOM-XSS-OR-REDIRECT" => "JS-DOM-SINK-AND-REDIRECT-PARITY-001",
            "HOLD-V145-STRICT-FOUNDATION-OFF" => "CLEAN-SEP-FOUNDATION-STRICT-DEFAULT-PARITY-001",
            "HOLD-V145-SIM-STEP-BUCKET-T" => {
                "CLEAN-SEP-SIM-DIST-SSOT-NO-STEP-BUCKET-OR-DUP-ERF-001"
            }
            "HOLD-V145-META-AIC-JUMP-OR-TY-RSS" => {
                "BIOSTAT-META-MODELFIT-DF-AND-TY-RELATIVE-RSS-001"
            }
            "HOLD-V146-JWT-SSOT" => "CLEAN-SEP-COMMON-SQLD-JWT-SSOT-001",
            "HOLD-V146-INGRESS-COREDNS" => "INGRESS-LIBSQL-NO-PUBLIC-PIPELINE-AND-COREDNS-001",
            "HOLD-V146-FAILBACK-ATTEST" => "DR-FAILBACK-RECONCILE-ATTESTED-001",
            "HOLD-V146-PG-VACUUM-FULL" => "PG-NO-AUTO-VACUUM-FULL-001",
            "HOLD-V146-SYSTEMONE-SRV" => "SRV-SYSTEMONE-THEOREM8-CPU-001",
            "HOLD-V146-FC-PORT-SPLIT" => "FC-SQLD-SUBDOMAIN-AND-PORT-SPLIT-001",
            "HOLD-V146-FC-CACHE-BOUND" => "FC-USER-DB-CACHE-BOUND-001",
            "HOLD-V146-AGT-SYSTEMONE" => "AGT-SYSTEMONE-SERIALIZED-TIMEOUT-001",
            "HOLD-V147-PROMOTER-LEX-OFFSET" => {
                "PROMOTER-SQLD-NO-LEX-OFFSET-AND-MULTI-ENTITY-NS-001"
            }
            "HOLD-V147-SELFHOST-DOCKERFILE-ENV" => {
                "SELFHOST-DOCKERFILE-LOCKED-NONROOT-AND-ENV-PARITY-001"
            }
            "HOLD-V147-SQLD-ADMIN-RAW-BASIC" => {
                "SQLD-ADMIN-BASIC-NORMALIZE-AND-FAILCLOSED-PROVISION-001"
            }
            "HOLD-V147-ZAPLIT-N8N-UI-CSS" => {
                "CLEAN-SEP-ZAPLIT-ZERO-N8N-DASHBOARDS-AND-UI-POSTCSS-001"
            }
            "HOLD-V148-ESCAPE-HTML-QUOTES" | "HOLD-V148-AI-CHAT-MARKDOWN" => {
                "JS-ESCAPE-HTML-QUOTE-SAFE-AND-CHAT-MARKDOWN-XSS-001"
            }
            "HOLD-V148-DATA-PLANE-NS" => "DATA-PLANE-SQLD-NAMESPACE-JWT-BIJECTION-001",
            "HOLD-V148-HEDGES-KENDALL-SWEEP" => {
                "BIOSTAT-EXACT-HEDGES-G-KENDALL-TRANSITIVE-AND-MICRO-SWEEP-001"
            }
            "HOLD-V128-SHM-DEAD-PID-OR-SPSC-RING" => {
                "FS-SHM-DEAD-PID-REAP-AND-SPSC-RING-INVARIANT-001"
            }
            "HOLD-V128-UPS-NYQUIST-POLLINTERVAL-OR-PARITY" => {
                "UPS-NUT-NYQUIST-POLLINTERVAL-AND-CONF-PARITY-001"
            }
            "HOLD-V129-CRM-SCHEMA-OR-STAGE-A" => {
                "CRM-STAGE-A-ZERO-CREDIT-GUARD-AND-SCHEMA-CHECK-001"
            }
            "HOLD-V129-EXTERNAL-LOCK" => "OUTBOUND-EXTERNAL-CONTACT-FAILCLOSED-LOCK-001",
            "HOLD-V129-DAILY7-OR-UI-AUTH" => "DAILY-SEVEN-HITL-REPORTS-AND-UI-AUTH-001",
            "HOLD-V129-FRESHPROTOCOL-OR-EVE" => "FRESHPROTOCOL-DAG-AND-K8S-ZAPLIT-ISOLATION-001",
            "OOD-R78-SQL-UNBOUNDED" => "SQL-BULK-BIND-CHUNK-AND-DP-FINITE-CHECK-001",
            "OOD-R78-GQL-BOMB" => "GRAPHQL-EXPANDED-FRAGMENT-AND-DIRECTIVE-GUARD-001",
            "HOLD-V149-SQLD-HRANA-NAMESPACE" => "SQLD-HRANA-NAMESPACE-HEADER-AND-GDPR-DUAL-NS-001",
            "HOLD-V149-PILOT-VAULT-BACKUP-AAD" => {
                "NATIVE-WEBVIEW-TRI-PLATFORM-ORIGIN-AND-BACKUP-AAD-001"
            }
            "HOLD-V149-URI-SRC-ESCAPE-HTML" => "JS-URI-ATTR-SCHEME-BEFORE-ESCAPE-HTML-001",
            "HOLD-V149-SCALE-INVARIANT-SOBOL" => {
                "BIOSTAT-SCALE-INVARIANCE-TOTAL-CMP-AND-OLS-GRANGER-001"
            }
            "HOLD-V149-MODULAR-RPC-LOCK" => "CLEAN-SEP-LANG-GRAPH-AND-MODULAR-MIGRATION-LOCK-001",
            "HOLD-V150-HARDCODED-SDX" => "SRV-NO-HARDCODED-SDX-BLOCK-PATH-001",
            "HOLD-V150-CHASSIS-STAMP" => "SRV-CHASSIS-KDF-MIGRATION-AND-UNLOCK-STAMP-001",
            "HOLD-V150-FAILBACK-WORM" => "SRV-FAILBACK-WORM-ISOLATED-PROMOTER-EXPORT-001",
            "HOLD-V150-DR-SSD-L1" => "SRV-STORAGE-DR-SSD-L1-ISOLATION-AND-PARITY-001",
            "HOLD-V150-FC-DEBUG-SSOT" => "FC-SECRET-STRUCT-REDACTED-DEBUG-AND-SQLD-SSOT-001",
            "HOLD-V151-USB-ENDURANCE-SDX" => "SRV-USB-ENDURANCE-UUID-NO-SDX-KEY-001",
            "HOLD-V151-SILICON-RTC-FALLACY" => "SRV-SILICON-VBAT-GEN-PMCON-AND-TURBO-MSR-001",
            "HOLD-V151-PROMOTER-X-NS" => "PROMOTER-CLOUDRUN-X-NAMESPACE-NO-HOST-OVERRIDE-001",
            "HOLD-V151-TF-PROMOTER-SA" => "TF-PROMOTER-SECRET-MANAGER-AND-SA-PARITY-001",
            "HOLD-V152-REPLICA-CLOUDCLIENT" => "SQLD-REPLICA-CLOUDCLIENT-AND-BROWSER-HRANA-NS-001",
            "HOLD-V152-NATIVE-KEYCHAIN-NAV" => {
                "NATIVE-KEYCHAIN-DP-BOUNDED-BACKUP-AND-FAILCLOSED-NAV-001"
            }
            "HOLD-V152-DP-LATTICE-SENS" => "DP-DISCRETE-LATTICE-SENSITIVITY-AND-BUDGET-LOCK-001",
            "HOLD-V152-CAUSAL-WETLAB-OLS" => {
                "BIOSTAT-CAUSAL-BACKDOOR-AND-WETLAB-OLS-SCALE-EQUIVARIANCE-001"
            }
            "HOLD-V152-VAULT-MODULAR-LOCK" => {
                "CLEAN-SEP-FOUNDATION-LOCK-TAG-AND-CROSS-PALLET-DOCTOR-001"
            }
            "HOLD-V153-SQLD-CONSUMER-NS" => "SQLD-CONSUMER-DEFAULT-NS-ROUTING-PARITY-001",
            "HOLD-V153-TF-DEFAULT-COMPUTE-SA" => "TF-GCP-ZERO-DEFAULT-COMPUTE-SA-PARITY-001",
            "HOLD-V153-EVE-BLOCKS-PRUNING" => {
                "K8S-SUBSTRATE-EVE-NETPOL-BLOCKS-PRUNING-AND-FINALITY-001"
            }
            "HOLD-V153-EDGE-FAST-RETRY" => "EDGE-UNWRAP-FAST-RETRY-AND-OS-MBR-BOOT-FLAG-001",
            "HOLD-V153-USB-ROOTHUB-PM" => "SRV-USB-ROOTHUB-PM-ON-AND-UPS-XHCI-TELEMETRY-001",
            "HOLD-V153-NEXT-INTL-POSTS" => "WEB-NEXT-INTL-POSTS-LOCALE-KEY-PARITY-001",
            "HOLD-V154-WORKSPACE-SQLD" => "SQLD-WORKSPACE-NO-RAW-REMOTE-BUILDER-OR-PIPELINE-001",
            "HOLD-V154-EDGE-SAFE-REPLAY" => {
                "EDGE-FAILOVER-GATEWAY-ONLY-AND-RFC9110-SAFE-REPLAY-001"
            }
            "HOLD-V154-ANDROID-BIOMETRIC" => {
                "NATIVE-ANDROID-BIOMETRIC-CALLBACK-HKDF-AND-VAULT-PARITY-001"
            }
            "HOLD-V154-DP-ERFCX-L2CLIP" => {
                "DP-VECTOR-L2-CLIP-AND-SCALED-ERFCX-ANALYTIC-GAUSSIAN-001"
            }
            "HOLD-V154-BIOSTAT-FDR-FUNNEL" => {
                "BIOSTAT-FDR-F64-DUVAL-TWEEDIE-AND-SCALE-FREE-SENSITIVITY-001"
            }
            "HOLD-V155-FC-UI-MONOCHROME" => "FC-UI-MONOCHROME-AND-CONTROL-GEOMETRY-001",
            "HOLD-V155-AGENTS-GEMINI4" | "HOLD-V155-AGENTS-SANDBOX" => {
                "AI-GEMINI4-INTERACTIONS-AND-WORKTREE-GUARD-001"
            }
            "HOLD-V156-ZERO-CLOUDCLIENT" => "CLEAN-SEP-ZERO-CLOUDCLIENT-AND-FOUNDATION-PARITY-001",
            "HOLD-V156-HTTP-DEBUG-ASSERT" => "HTTP-NO-DEBUG-ASSERT-ON-UNTRUSTED-REQUEST-INPUT-001",
            "HOLD-V156-MCP-SANDBOX-GATE" => "MCP-SANDBOX-SCOPE-ISOLATION-AND-ENV-GATE-001",
            "HOLD-V156-FL-AAD-V2-DEDUP" => {
                "FL-CANONICAL-LENGTH-PREFIXED-AAD-AND-ONE-HUMAN-ONE-VOTE-001"
            }
            "HOLD-V156-BIOSTAT-META-CAUSAL" => {
                "BIOSTAT-META-EQUILIBRATION-MORRIS-AND-PC-STABLE-F64-001"
            }
            "HOLD-V157-LOCALCLIENT-BOUNDARY" => {
                "CLEAN-SEP-LOCALCLIENT-ROOT-MANIFEST-AND-TRAVERSAL-001"
            }
            "HOLD-V157-VAULT-BACKUP-SIDECAR" => {
                "VAULT-BACKUP-REMOTE-REPLICA-AND-SIDECAR-ZEROIZE-001"
            }
            "HOLD-V157-AI-METRICS-COHESION" => "AI-METRICS-LCOM-COHESION-TAG-AND-SLA-BOUND-001",
            "HOLD-V157-HTTP-PATH-DEBUG-ASSERT" => "HTTP-PATH-HEADER-BODY-NO-DEBUG-ASSERT-001",
            "HOLD-V157-BIOSTAT-NIST-FL" => "BIOSTAT-NIST-MOMENTS-SCALE-EQUIV-AND-FL-NORM-SLICE-001",
            "HOLD-V158-SLA-SWITCHER" => "AI-SLA-SWITCHER-AND-GEMINI4-DEFAULT-001",
            "HOLD-V158-HYBRID-ESCALATION" => "AI-HYBRID-ESCALATION-AND-FAILURE-CLASSIFIER-001",
            "HOLD-V158-AMPERE-UPS-CAP" => "SRV-GPU-SINGLE-AMPERE-AND-UPS330W-CAP-001",
            "HOLD-V158-LIVING-BACKLOG" => "AIS-LIVING-BACKLOG-SORTED-SCHEMA-001",
            "HOLD-V159-SOVEREIGN-LOCAL" => "AI-SOVEREIGN-LOCAL-ZERO-GEMINI-FALLBACK-001",
            "HOLD-V159-PROMPT-MANIFEST" => "AI-PROMPT-MANIFEST-NO-TAIL-LOSS-001",
            "HOLD-V159-BACKLOG-OPP-SPAN" => "AIS-BACKLOG-OPPORTUNITY-AND-SYMBOL-SPAN-001",
            "HOLD-V159-AMPERE-NOMMAP" => "SRV-AMPERE-NOMMAP-AND-HEARTBEAT-LEASE-001",
            "HOLD-V160-RETIRED-MODEL" => "AIS-ROUTER-NO-RETIRED-MODEL-001",
            "HOLD-V160-IDLE-WATERFALL" => "AI-IDLE-WATERFALL-NO-WALLCLOCK-NOCTURNAL-001",
            "HOLD-V160-TELEMETRY-GATE" => "SEC-UNTRUSTED-ISSUE-AND-TELEMETRY-GATE-001",
            "HOLD-V160-COHESIVE-CLI" => "AIS-COHESIVE-CONTEXT-PACK-AND-TELEMETRY-001",
            "HOLD-V160-MULTIVENDOR-UPS" => "SRV-UPS-MULTIVENDOR-PEUKERT-SCALING-001",
            "HOLD-V161-PLATFORM-SHARED-DB" | "HOLD-V161-OFFER-MEDIA-LOCAL" => {
                "PLATFORM-DB-AND-OFFER-MEDIA-SHARED-DB-001"
            }
            "HOLD-V161-EDGE-ARRAYBUFFER" => "EDGE-WORKER-STREAMING-PASS-THROUGH-001",
            "HOLD-V161-AUTH-UA-TTL" => "AUTH-NO-USER-AGENT-TTL-ESCALATION-001",
            "HOLD-V161-BIOSTAT-SCALE-EQUIV" => "BIOSTAT-OLAP-BAYESIAN-STABILITY-SCALE-EQUIV-001",
            "HOLD-V162-PAID-CANARY-TIER" => "AI-HYBRID-PAID-CANARY-TIER-AND-SPEND-001",
            "HOLD-V162-MORNING-REPORT" => "AI-MORNING-REPORT-AND-BUDGET-LEDGER-001",
            "HOLD-V162-SYSTEMD-RW-PATHS" => "SRV-SYSTEMD-OPTIONAL-RW-PATHS-001",
            "HOLD-V163-SPLIT-BRAIN-WIRING" => "COMPOSITION-ROOT-NO-SPLIT-BRAIN-LOCAL-DB-001",
            "HOLD-V163-GDPR-CLOSURE" => "GDPR-SHARED-DB-SCHEMA-CLOSURE-001",
            "HOLD-V163-SIGNED-LIMIT" => "HTTP-SIGNED-LIMIT-VEC-CAPACITY-AND-SQLITE-BOUND-001",
            "HOLD-V163-INLINE-HTML-CSP" => "HTTP-INLINE-HTML-CSP-AND-CONTENT-DISPOSITION-001",
            "HOLD-V163-OLAP-CHAN" => "BIOSTAT-OLAP-CHAN-VARIANCE-NO-TEXTBOOK-CANCELLATION-001",
            "HOLD-V163-HONEST-R2" => "BIOSTAT-HONEST-R2-NO-SYNTHETIC-METRIC-CLAMP-001",
            "HOLD-V164-PORTFOLIO-CURSOR" | "HOLD-V164-AUTOCODE-CAP-STALL" => {
                "AI-AUTOCODE-CURSOR-CAP-AND-STALL-001"
            }
            "HOLD-V164-AGENT-WAL-SLUG" => "AI-AGENT-ISOLATED-WAL-STORE-AND-DR-SLUG-001",
            "HOLD-V164-ZAPLIT-AGENT-AUTH" | "HOLD-V164-SCHED-UNSTARVE" => {
                "ZAPLIT-CONTROL-PLANE-AGENT-HITL-AUTH-001"
            }
            "HOLD-V164-QWEN4-ENGRAM" => "SRV-QWEN4-ENGRAM-MMAP-AND-CUTOVER-001",
            "HOLD-V166-UPS-OFFDELAY" | "HOLD-V166-UPS-UNCLIP" => {
                "SRV-NUT-CPS-OFFDELAY-60S-AND-UNCLIP-001"
            }
            "HOLD-V166-IVY-MOE-SHARE" | "HOLD-V166-QWEN36-DEFAULT" => {
                "SRV-IVYBRIDGE-3770K-ZERO-CPU-MOE-SHARE-001"
            }
            "HOLD-V166-AUTOCODE-NO-DRYRUN" | "HOLD-V166-AUTOCODE-JOURNAL" => {
                "AI-AUTOCODE-PERSIST-APPROVED-BRANCH-AND-STEP-JOURNAL-001"
            }
            "HOLD-V166-UNGATED-CELL" | "HOLD-V166-SCHED-RED-BLUE" => {
                "AGENT-LOOPS-NO-VACUOUS-SWEEP-OR-UNGATED-SUPERVISOR-001"
            }
            "HOLD-V165-HOSTED-DB-ALL" => "HOSTED-REMOTE-DB-FAIL-CLOSED-ALL-SURFACES-001",
            "HOLD-V165-MCP-ALLOWLIST" => "MCP-ENV-SCOPE-ALLOWLIST-AND-PROD-GUARD-001",
            "HOLD-V165-CSV-DEFANG" => "HTTP-CSV-FORMULA-DEFANG-AND-DOWNLOAD-CSP-001",
            "HOLD-V165-SIM-PAGINATION" => "HTTP-UNBOUNDED-PAGINATION-LIMIT-CLAMP-001",
            "HOLD-V165-BIOSTAT-SSTOT" => "BIOSTAT-CENTERED-SSTOT-AND-HONEST-EXTRACTOR-001",
            "HOLD-V165-LEAN-SIGNED-R2" => "LEAN-SIGNED-R2-AND-DETERMINISTIC-BASELINE-001",
            "HOLD-V167-STAGING-SPLIT-BRAIN" => "STAGING-DB-SHARED-OR-HOSTED-VALIDATED-001",
            "HOLD-V167-SHARED-WIRING-SQLD-NS" => "SHARED-WIRING-SQLD-NAMESPACE-URL-PARITY-001",
            "HOLD-V167-CSV-CWE1236-SORT" => "CSV-CWE1236-LOCALE-SEMICOLON-AND-WHITESPACE-001",
            "HOLD-V167-PLAID-CLEARTEXT-HTTP" => "DEBUG-DB-DOWNLOAD-ADMIN-AND-NOSNIFF-001",
            "HOLD-V167-BAYLOR-FAKE-JITTER" => "BIOSTAT-NO-FAKE-BOOTSTRAP-OR-BIO-TAUTOLOGY-001",
            "HOLD-V167-BESSEL-POP-DIVISOR" => "BIOSTAT-PHIPSON-SMYTH-AND-BESSEL-SUMMARY-001",
            "HOLD-V168-BACKLOG-TELEMETRY" => {
                "AIS-BACKLOG-TOTAL-CONVERGENCE-AND-TELEMETRY-RULECODE-001"
            }
            "HOLD-V168-AUTOCODE-700-CAP" => {
                "AI-AUTOCODE-700USD-CONTINUOUS-CARBON-HYDROGEN-AND-RATCHET-001"
            }
            "HOLD-V168-SENSORS-FEEDERS" => "AI-CHAOS-MONKEY-AND-SCREENSHOT-INBOX-TO-BACKLOG-001",
            "HOLD-V168-MODEL-VAULT" => {
                "SRV-SOVEREIGN-MODEL-VAULT-GGUF-MAGIC-AND-ARCHIVE-MIRROR-001"
            }
            "HOLD-V169-DRAFTS-ACL" => "AGENT-ROI-SALES-DRAFT-IMAP-APPEND-ONLY-001",
            "HOLD-V169-BOARD-RECAP" => "AGENT-BOARD-FIRST-MONDAY-AND-30D-PACKET-001",
            "HOLD-V169-CRM-PRINCIPAL" => "AGENT-CRM-PRINCIPAL-EMAIL-SCRUB-001",
            "HOLD-V169-DOCUMENSO-SEED" => "AGENT-DOCUMENSO-TEMPLATE-SEED-AND-CANARY-001",
            "HOLD-V170-PORTFOLIO-BUDGET" => "AUTOCODE-PORTFOLIO-SHARED-BUDGET-AND-BASE-BRANCH-001",
            "HOLD-V170-NONEMPTY-DIFF" => "AUTOCODE-BASELINE-NO-FMT-AND-NONEMPTY-DIFF-GATE-001",
            "HOLD-V170-IMAP-LITERAL" => "IMAP-DRAFTS-LITERAL-NO-SMTP-DOTSTUFF-AND-SENDER-NAME-001",
            "HOLD-V170-POSTHOG-PROXY" => {
                "POSTHOG-STUB-QUEUE-PROXY-MATCHER-AND-CALIBRATED-FISHER-001"
            }
            "HOLD-V170-DOCUMENSO-WAKE" => "DOCUMENSO-WAKE-ORDER-AND-PER-SEAT-BOARD-RECAP-001",
            _ => "",
        };
        if hits.iter().any(|f| f.rule_code == expected) {
            tp += 1;
        } else {
            missed.push((*id).to_string());
        }
    }
    (tp, total, missed)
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
            "HOLD-R379-FC-MERKLE-ODD-LEAF-DUP",
            "relocated/r379_fc/compression.rs",
            "pub fn compute_chunk_merkle_root(xs: &[[u8; 32]]) { xs[0].unwrap_or(pair[0]); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R379-FC-PROVIDER-TURSO-PLATFORM-FALLBACK",
            "relocated/r379_fc/user_database.rs",
            "fn is_explicit_external_turso() { self.platform_client }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-R379-FC-SFLOAT-UNCHECKED-NAN-2047",
            "relocated/r379_fc/HomeKitManager.swift",
            "static func decodeSfloat16() { return 2047.0 }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R379-FC-CDC-CURSORLESS-CHUNK-RESEND",
            "relocated/r379_fc/LibSqlVaultActor.swift",
            "func exportUnsyncedStatements() { ORDER BY created_at_utc_ms DESC LIMIT 20 }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R380-FC-SYNC-SPAWN-8MB-VEC",
            "relocated/r380_fc/turso_sync.rs",
            "fn f() { record_sync_batch_crud_integrity_ops(&state, &user_id, &statements); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R380-FC-TURSO-OPTIONAL-URL-BYPASS",
            "relocated/r380_fc/validation.rs",
            "match s { \"turso\" => validate_api_key_with_optional_url(f, s, n) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-R380-FC-ANDROID-NO-CANONICAL-VIEW",
            "relocated/r380_fc/LocalVaultDatabase.kt",
            "class LocalVaultDatabase {}\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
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

fn yaml_doc_to_flow(val: &serde_yaml::Value, reverse_keys: bool) -> serde_json::Value {
    match val {
        serde_yaml::Value::Null => serde_json::Value::Null,
        serde_yaml::Value::Bool(b) => serde_json::Value::Bool(*b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::json!(i)
            } else if let Some(u) = n.as_u64() {
                serde_json::json!(u)
            } else if let Some(f) = n.as_f64() {
                serde_json::json!(f)
            } else {
                serde_json::Value::Null
            }
        }
        serde_yaml::Value::String(s) => serde_json::Value::String(s.clone()),
        serde_yaml::Value::Sequence(seq) => serde_json::Value::Array(
            seq.iter()
                .map(|item| yaml_doc_to_flow(item, reverse_keys))
                .collect(),
        ),
        serde_yaml::Value::Mapping(map) => {
            let mut entries: Vec<(String, serde_json::Value)> = map
                .iter()
                .filter_map(|(k, v)| {
                    k.as_str()
                        .map(|ks| (ks.to_string(), yaml_doc_to_flow(v, reverse_keys)))
                })
                .collect();
            if reverse_keys {
                entries.reverse();
            }
            let mut out = serde_json::Map::new();
            for (k, v) in entries {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_yaml::Value::Tagged(t) => yaml_doc_to_flow(&t.value, reverse_keys),
    }
}

fn apply_metamorphic_evasion(
    src: &str,
    rel: &str,
    op: CompositionalEvasionOp,
    seed: u64,
) -> String {
    if matches!(op, CompositionalEvasionOp::YamlFlowBlockStyleToggle)
        && (rel.ends_with(".yaml") || rel.ends_with(".yml"))
    {
        use serde::Deserialize;
        let mut docs = Vec::new();
        for doc_de in serde_yaml::Deserializer::from_str(src) {
            let Ok(doc) = serde_yaml::Value::deserialize(doc_de) else {
                break;
            };
            let flow = yaml_doc_to_flow(&doc, seed % 2 == 1);
            if let Ok(s) = serde_json::to_string(&flow) {
                docs.push(s);
            }
        }
        if !docs.is_empty() {
            return docs.join("\n---\n");
        }
        return src.to_string();
    }
    let is_c_comment_lang = rel.ends_with(".rs")
        || rel.ends_with(".ts")
        || rel.ends_with(".tsx")
        || rel.ends_with(".js");
    if !is_c_comment_lang {
        return src.to_string();
    }
    if matches!(op, CompositionalEvasionOp::IntraFunctionBodyPadding) {
        let search_from = src.find(") { ").map(|p| p + 2).or_else(|| src.find("{ "));
        if let Some(idx) = search_from {
            let mut pad = String::with_capacity(5600);
            for i in 0..190u32 {
                if rel.ends_with(".rs") {
                    pad.push_str(&format!("let _ais_pad_{seed}_{i} = {i}u32;\n"));
                } else {
                    pad.push_str(&format!("const _aisPad_{seed}_{i} = {i};\n"));
                }
            }
            let mut out = String::with_capacity(src.len() + pad.len() + 8);
            out.push_str(&src[..idx + 2]);
            out.push_str(&pad);
            out.push_str(&src[idx + 2..]);
            return out;
        }
        return src.to_string();
    }
    if !matches!(
        op,
        CompositionalEvasionOp::WhitespaceAndCommentSplit
            | CompositionalEvasionOp::StripTargetFnGuard
    ) {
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

fn holdout_cases_batch_25(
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
                "HOLD-V62-PRIVILEGED-SHELL-INTERP",
                "holdout_r77_shell.rs",
                "pub fn apply_sqld_migrations_to() { let _ = sh_out(&format!(\"k3s kubectl {}\", a)); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::WhitespaceAndCommentSplit,
            ),
            (
                "HOLD-V62-DEK-STDIN-UNCHECKED",
                "holdout_r77_stdin.rs",
                "fn check_vault_acl_and_luks() { let _ = writeln!(stdin, \"{tok}\"); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::WhitespaceAndCommentSplit,
            ),
            (
                "HOLD-V62-DR-CHAOS-NO-RAM-MOUNT",
                "holdout_r77_dr.rs",
                "fn verify_entity_cluster_restore() { run_cmd_checked(\"docker\", &[\"run\", \"-d\"], \"x\"); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V62-K8S-OCI-VOL-UNMOUNTED",
                "holdout_r77_k8s_vol.yaml",
                "spec:\n  containers:\n    - name: vault\n      image: hashicorp/vault@sha256:def\n      volumeMounts:\n        - mountPath: /vault/file\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
        (
            "HOLD-V62-SYSTEMD-TIMER-UNHARDENED",
            "holdout_r77_systemd_net.service",
            "[Service]\nNoNewPrivileges=yes\nLockPersonality=yes\nRestrictSUIDSGID=yes\nSystemCallArchitectures=native\nExecStart=/usr/local/bin/shigaki-srv flipper-sentinel\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V62-SHEDDER-BLOCKING-TOKIO",
            "holdout_r77_psi.rs",
            "pub async fn run_psi_shedder() { restore_load(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
    ]
}

fn holdout_cases_batch_26(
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
            "HOLD-V63-USER-ROOT-SECCOMP-DROP",
            "holdout_r79_systemd.service",
            "[Service]\nType=oneshot\nUser=root\nProtectClock=yes\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V63-PROM-ONESHOT-ALIASING",
            "holdout_r79_prom.yaml",
            "- alert: SystemdUnitFailed\n  expr: node_systemd_unit_state{state=\"failed\"} == 1\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V63-TLS-SCLIENT-NO-HOSTNAME",
            "holdout_r79_verify.rs",
            "fn v() { let _ = Command::new(\"openssl\").args([\"s_client\", \"-connect\", \"a:443\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V63-CURL-STDIN-SECRET",
            "holdout_r79_verify_curl.rs",
            "fn c() { let _ = Command::new(\"curl\").args([\"-sS\", \"-K\", \"-\", &u]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V63-SH-OUT-WRAPPER",
            "holdout_r79_sh_out.rs",
            "fn sh_out(cmd: &str) -> String { cmd.to_string() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
    ]
}

fn holdout_cases_batch_27(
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
    let _ = res_pallets;
    let ag_pallets: BTreeSet<PalletKind> = core_pallets
        .iter()
        .copied()
        .chain(std::iter::once(PalletKind::Agents))
        .collect();
    vec![
            (
                "HOLD-V64-AI-GW-NO-ENTITY-CT",
                "relocated/gw/auth_ai.rs",
                "fn verify_ai_bearer(h: &str, exp: &str) -> bool { h == exp }\npub async fn ai_chat_completions() {}\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V64-DOC-DRAFT-DISTRIBUTE",
                "relocated/mcp/draft_env.rs",
                "pub async fn create_documenso_draft_envelope() { let u = \"/envelope/distribute\"; let _ = u; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V64-TS-DOC-TEAM-KEYS",
                "relocated/crm/doc_auth.ts",
                "export function getDocumensoTeamKeys() { return JSON.parse(process.env.DOCUMENSO_TEAM_KEYS || '{}'); }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V64-LEASE-IDLE-KEEPALIVE",
                "relocated/core/lease.rs",
                "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn with_broker() { let _ = reqwest::Client::builder().build(); } }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V64-ORPHAN-TOOL-COMPACT",
                "relocated/core/compact.rs",
                "pub struct HeavyInferenceLease; pub fn compact_openai_messages_for_slot(m: &[Value]) -> Vec<Value> { m.to_vec() }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V64-TWENTY-AFTER-PAGINATE",
                "relocated/mcp/cursor.rs",
                "pub async fn fetch_twenty_cursor_page() { let q = \"&after=\"; let _ = q; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V64-BANDIT-NOW-UNIX-KEY",
                "relocated/svc/bandit_dec.rs",
                "fn record_bandit_decision_from_job(now_unix: u64) { let id = format!(\"bandit:{}:{}:{}\", \"e\", \"k\", now_unix); let _ = id; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::WhitespaceAndCommentSplit,
            ),
            (
                "HOLD-V64-PROM-UNSCOPED-NS",
                "relocated/mcp/res_prom.rs",
                "pub async fn fetch_entity_resource_usage() { let q = \"container_memory_rss\"; let _ = q; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V64-SABLIER-THERMAL-COUPLE",
                "relocated/srv/sablier_gov.rs",
                "async fn handle_sablier_wake() { let _ = inner.current_thermal_mode(now); }\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
        ]
}

fn holdout_cases_batch_28(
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
            "HOLD-V65-SOCKET-WRITE-UNBOUNDED",
            "holdout_r82_alerts.rs",
            "async fn handle_alert_conn(mut sock: TcpStream) { let _ = sock.write_all(b\"ok\").await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V65-DO-POISON-PILL-REPLAY",
            "holdout_r82_worker.js",
            "async replayBufferedWebhookRow(row) { const raw = atob(row.body_b64); return fetch(u, { body: raw }); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V65-MSR-THREAD-SUM",
            "holdout_r82_msr.rs",
            "fn throt() -> u64 { let mut t = 0; for cpu in 0..8 { t = t.saturating_add(read_u64(\"package_throttle_count\")); } t }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V65-SLA-UNWEIGHTED-OFFSET",
            "holdout_r82_sla.rs",
            "pub fn evaluate_fault_tree() -> f64 { let wan_switchover_budget_s = 120.0; wan_switchover_budget_s }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_29(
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
    let _ = (res_pallets, fc_pallets);
    let ag_pallets: BTreeSet<PalletKind> = core_pallets
        .iter()
        .copied()
        .chain(std::iter::once(PalletKind::Agents))
        .collect();
    vec![
            (
                "HOLD-V66-K8S-NONCANONICAL-SLUG",
                "infra/k8s/relocated_sat.yaml",
                "metadata:\n  labels:\n    legal-entity: devon-shigaki-personal\n",
                srv_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V66-APOLLO-NONAME-HANDOFF",
                "relocated/roles/apollo_sync.rs",
                "async fn sync_apollo_saved_contacts_6h() { let _ = mcp.call_tool(r, \"crm.apollo_contacts_search\", &a).await; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V66-TWENTY-UNIT-MISMATCH",
                "relocated/svc/sched_schema.rs",
                "async fn heal_twenty_crm_cell() { if let Ok(healed) = ensure_twenty_content_schema().await { obj_count = healed; } }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V66-TWENTY-NO-INDEX-DEDUP",
                "relocated/roles/dedup_http.rs",
                "pub async fn fetch_and_audit_crm_duplicates_with_store() { let _ = client.get(\"/rest/companies\"); }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V66-LLAMA-UNPINNED-BG",
                "relocated/core/inf_bg.rs",
                "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self) { let p = json!({\"cache_prompt\": true}); } }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
            (
                "HOLD-V66-CAPSULE-PREPEND",
                "relocated/svc/ai_gw_pfx.rs",
                "pub async fn ai_chat_completions() { let capsule = \"vol\"; let mut messages = vec![json!({ \"role\": \"system\", \"content\": capsule })]; }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::WhitespaceAndCommentSplit,
            ),
            (
                "HOLD-V66-AI-ROUTER-WEBHOOK-CAP",
                "relocated/svc/router_cap.rs",
                "pub fn build_router() { let _ = Router::new().route(\"/v1/entities/:entity/ai/v1/chat/completions\", post(h)).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)); }\n",
                ag_pallets.clone(),
                CompositionalEvasionOp::WhitespaceAndCommentSplit,
            ),
            (
                "HOLD-V66-MAIL-SPACE-COLON-FAKE-RE",
                "relocated/roles/mail_spamd.rs",
                "pub fn normalize_subject(raw: &str) -> String { raw.strip_prefix(\"re:\").unwrap_or(raw).to_string() }\n",
                ag_pallets,
                CompositionalEvasionOp::StripTargetFnGuard,
            ),
        ]
}

fn holdout_cases_batch_30(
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
            "HOLD-V67-CLI-TRY-JOIN-SWALLOW",
            "holdout_r84_main.rs",
            "fn main() { let a = tokio::spawn(x()); let b = tokio::spawn(y()); let _ = tokio::try_join!(a, b); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V67-DR-UNIX-PG-ISREADY",
            "holdout_r84_dr.rs",
            "fn wait_chaos_postgres_tcp_ready() { Command::new(\"docker\").args([\"exec\", c, \"pg_isready\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V67-PROMOTER-RAW-SECRET",
            "holdout_r84_sec.rs",
            "fn read_coord_env() -> Option<String> { std::fs::read_to_string(\"/etc/x\").ok() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V67-DO-ALARM-NO-DLQ-PRUNE",
            "holdout_r84_worker.js",
            "class C { async alarm() { const rows = this.sql.exec('SELECT 1'); return rows; } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
    ]
}

fn holdout_cases_batch_31(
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
            "HOLD-V68-PLAID-PLAINTEXT-SYNC",
            "apps/product/adapters/src/plaid/client/unseen_storage.rs",
            "impl PlaidClient { pub(crate) async fn store_access_token_in_database(&self) { let _ = \"INSERT INTO transactions_sync (access_token)\"; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V68-MCP-ORIGIN-PREFIX",
            "apps/product/mcp/src/unseen_origin.rs",
            "fn is_allowed_mcp_origin(origin: &str) -> bool { origin.starts_with(\"http://localhost:\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V68-CRM-GCP-RAW-PROJECT",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-gcp.ts",
            "const ALLOWED_GCP_ENDPOINTS = [/https:\\/\\/run\\.googleapis\\.com/]; export function isEndpointAllowed(e: string) { return e.includes('/projects/p'); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V68-CRM-HOGQL-UNVALIDATED",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-ph.ts",
            "switch (query_type) { case 'HogQLQuery': queryPayload = { kind: 'HogQLQuery', query }; break; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V68-CRM-FETCH-UNBOUNDED",
            "apps/service/crm/src/logic-functions/src/logic-functions/unseen-retry.ts",
            "export async function fetchWithRetry(url: string) { return fetch(url); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V68-WEB-UNPOOLED-USERDB",
            "apps/product/app/src/services/unseen_db.rs",
            "pub struct UserDatabaseService { shared_db: Arc<Database> } impl UserDatabaseService { pub async fn connect_shared_hardened(&self) { let _ = shared_wiring::connect_hardened(&self.shared_db).await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
    ]
}

fn holdout_cases_batch_32(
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
    let _ = (res_pallets, fc_pallets);
    let ag_pallets: BTreeSet<PalletKind> = core_pallets
        .iter()
        .copied()
        .chain(std::iter::once(PalletKind::Agents))
        .collect();
    vec![
        (
            "HOLD-V69-BURST-NO-MODEL",
            "crates/agent-core/src/unseen_burst_router.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_raw_openai_for(&self, use_burst: bool) { let t = self.rent_with_retry().await; let _ = self.acquire_heavy_slot().await; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V69-GOV-P0-SAVEPOINT",
            "crates/shigaki-srv/src/unseen_gov_savepoint.rs",
            "fn try_rent_slot(&mut self) { if mode == GovernorMode::DrainAtSavepoint && (req.lane == SlotLane::HeavyExclusive || req.priority > 1) { return Err(x); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V69-XYZ-IN-COM-CRM",
            "crates/agent-roles/src/unseen_sim_cascade.rs",
            "pub async fn build_grounded_tri_entity_campaign_with_notes() { let _ = sim.cascade_scope == \"lab_and_nonprofit_only\"; let com_draft = None; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V70-SABLIER-HEAVY-SAT",
            "crates/shigaki-srv/src/unseen_sablier_heavy.rs",
            "fn lane_active_count(&self, lane: SlotLane, now: u64) -> usize { if lane == SlotLane::HeavyExclusive && self.active_sablier.is_some() { 1 } else { 0 } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V70-TRAEFIK-SSE-BUF",
            "infra/k8s/unseen_traefik_sse.yml",
            "  routers:\n    crm-https:\n      rule: \"Host(`crm.freshcredit.com`)\"\n      middlewares:\n        - \"edge-limits\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V70-WORKER-SSE-DEADLINE",
            "infra/cloudflare/unseen_cf_sse.js",
            "function resolveOriginTimeoutMs(m) { return 25000; } async function tryBareMetalPrimaryFetch() { return fetch(req); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V70-GATEWAY-LIVE-SSE",
            "crates/agent-service/src/unseen_gateway_sse.rs",
            "async fn build_entity_state_capsule() {} pub async fn ai_chat_completions() { if stream { return Ok(format_openai_sse(&c, &m)); } }\n",
            ag_pallets,
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
    ]
}

fn holdout_cases_batch_33(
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
    let _ = res_pallets;
    let ag_pallets: BTreeSet<PalletKind> = core_pallets
        .iter()
        .copied()
        .chain(std::iter::once(PalletKind::Agents))
        .collect();
    vec![
        (
            "HOLD-V71-DEAD-LEGACY-POOL",
            "apps/product/adapters/src/unseen_legacy_pool.rs",
            "#[allow(clippy::disallowed_types)]\npub struct ConnectionPool { local_client: Arc<LocalClient> }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V71-ROUTE-SHARED-DB",
            "apps/product/app/src/routes/unseen_route_pool.rs",
            "pub async fn handler(State(state): State<AppState>) { let _ = state.user_db_service.shared_db(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V71-OPFS-SYNC-PLAID",
            "apps/product/app/static/js/unseen_browser_sync.js",
            "const tablesToSync = ['user_profile', 'accounts', 'transactions_sync'];\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V71-MCP-SSRF-AND-CORS",
            "apps/product/mcp/src/unseen_mcp_ssrf.rs",
            "pub fn validate_byok_endpoint_url(raw_url: &str) { let _ = raw_url.strip_prefix(\"https://\"); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V71-CRM-HTTP-SAFETY",
            "apps/service/crm/cloud-functions/unseen_cf_http.js",
            "function resolvePinnedOriginUrl(b, p) { return b + p; }\nasync function pinnedFetch(b, p) { return fetch(b + p); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V72-KV-STRIDE-COMPACT",
            "crates/agent-core/src/unseen_kv_stride.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub fn compact_openai_messages_for_slot(m: &[Value], max_chars: usize) { let sys_cap = max_chars / 2; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V72-BURST-P0-PREEMPT",
            "crates/agent-core/src/unseen_p0_preempt.rs",
            "pub struct HeavyInferenceLease; impl HeavyInferenceLease { pub async fn chat_json_schema_for(&self, use_burst: bool) { let u = if use_burst { 1 } else { 2 }; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V72-PROM-EMPTY-CONT",
            "crates/agent-mcp/src/unseen_cadvisor_prom.rs",
            "async fn query_prom_pod_rss_map() { let q = \"container!=\\\"\\\",namespace=\\\"n\\\"\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V72-CASCADE-LOCK",
            "crates/agent-roles/src/unseen_cascade_singleflight.rs",
            "pub async fn process_research_campaign_backlog_and_tasks() { let _ = load_research_simulation_catalog(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V73-TWENTY-GQL-LAYOUT",
            "crates/agent-roles/src/unseen_twenty_gql.rs",
            "async fn fetch_layout_tab_and_widgets() { let q = \"query($id: UUID!) { getPageLayout(id: $id) { tabs { widgets { id title type objectMetadataId configuration } } } }\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V73-EPHEMERAL-CTX",
            "crates/agent-service/src/unseen_ephemeral_ctx.rs",
            "pub async fn ai_chat_completions() { let _ = sys_parts.push(t.to_string()); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V73-DASH-AGG-SIM",
            "crates/agent-roles/src/unseen_dash_agg_sim.rs",
            "fn rich_text_cfg(m: &str) -> Value { json!({ \"configurationType\": \"STANDALONE_RICH_TEXT\", \"body\": { \"markdown\": m, \"blocknote\": Value::Null } }) }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V74-PASSIVE-CTX",
            "crates/agent-service/src/unseen_passive_ctx.rs",
            "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V74-P0-FALLBACK",
            "crates/agent-service/src/unseen_p0_fallback.rs",
            "async fn run_streaming_ai_chat() { let _ = 1; }\npub async fn ai_chat_completions() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V74-BG-DETERMINISTIC",
            "crates/agent-roles/src/unseen_bg_det.rs",
            "pub async fn reconcile_agent_dashboards() { let _ = HeavyInferenceLease; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V74-KEPLER-TJMAX",
            "crates/shigaki-srv/src/unseen_kepler_tjmax.rs",
            "pub fn evaluate_kepler_thermal_state(max_temp_c: f64) { if max_temp_c >= 70.0 { return; } }\nfn try_rent_slot(&mut self) { let m = self.current_thermal_mode(0); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-SRV-NEUTRALITY",
            "crates/shigaki-srv/src/unseen_srv_neutral.rs",
            "fn is_valid_governor_tenant(e: &str) -> bool { let _ = GovernanceSeat::BoardChair; true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-TEAM-ROUTING",
            "crates/agent-roles/src/unseen_team_routing.rs",
            "pub fn select_scope_assignee() { let _ = 1; }\npub fn stage_person_followup_task_for_crm() { let _ = select_scope_assignee(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-DAO-ENCLAVE",
            "crates/agent-service/src/unseen_dao_enclave.rs",
            "fn verify_ai_bearer() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-SEC-MIME-NO4B",
            "crates/agent-roles/src/unseen_sec_mime_no4b.rs",
            "async fn synthesize_secretary_reply() { let m = Some(\"qwen35-4b\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-CRM-CLEANUP",
            "crates/agent-roles/src/unseen_crm_cleanup.rs",
            "pub fn stage_report_envelope_for_crm() { let task_raw = format!(\"t|{utc_day}\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V76-SEC-THROTTLE",
            "crates/agent-roles/src/unseen_sec_throttle.rs",
            "pub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-TWENTY-CHANNEL",
            "crates/shigaki-srv/src/verify/unseen_mail94.rs",
            "pub fn validate_twenty_channels(rows: &str) -> Result<(), String> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-REMINDER-ASSIGN",
            "crates/agent-roles/src/unseen_sec_assign94.rs",
            "pub async fn dispatch_daily_priority_reminders() { let _ = send_entity_email_with_cap(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-POST-SEND-SMS",
            "crates/agent-roles/src/unseen_sms94.rs",
            "pub async fn send_entity_sms_with_cap() { if st.as_u16() != 401 { return Err(e); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-CAL-GUEST-JWT",
            "crates/agent-roles/src/unseen_cal94.rs",
            "pub async fn dispatch_calendar_meeting_reminders() { let ext_guests = vec![]; for g in ext_guests { let u = \"?jwt=1\"; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-PROBE-SLUG",
            "crates/agent-service/src/unseen_probe94.rs",
            "fn emit_probe_degradation() { let t = \"Satellite Probe Degraded (\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V77-WEBHOOK-SYS1",
            "crates/agent-service/src/unseen_hook94.rs",
            "async fn webhook_documenso() { let _ = report_tx.try_send(env); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V78-GW-USAGE",
            "crates/agent-service/src/unseen_gw_usage95.rs",
            "async fn run_streaming_ai_chat() { done_chunk[\"usage\"] = u; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V78-GW-CTX",
            "crates/agent-service/src/unseen_gw_ctx95.rs",
            "pub async fn ai_models_list() { let _ = json!({ \"context_window\": 8192 }); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V78-GW-BUDGET",
            "crates/agent-core/src/unseen_gw_budget95.rs",
            "pub async fn chat_raw_openai_stream_for() { let slot_budget = if use_burst { 14_000 } else { 4_000 }; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V78-GW-POSTURE",
            "crates/agent-service/src/unseen_gw_posture95.rs",
            "async fn execute_secretary_tool_call() -> Option<String> { Some(\"10.42.0.1\".into()) }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V78-STALE-STREAM",
            "crates/shigaki-srv/src/verify/unseen_wl95.rs",
            "pub fn evaluate_postgres_parity(m: &PgParityMetrics) -> bool { m.crm_count >= 5966 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V79-OAUTH-BASIC-LEASE",
            "relocated/unseen_oauth_r93.rs",
            "pub(crate) fn oauth_client_auth_for(s: &str) -> OAuthClientAuth { OAuthClientAuth::FormBody }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V79-VAULT-VC2-SHRED",
            "relocated/unseen_vault_r93.rs",
            "async fn store_encrypted_plaid_credential() { let _ = encrypt_vault_credential_token; let _ = freshcredit_security::encrypt_token(\"secret\"); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::InjectDeadSiblingGuardDecoy,
        ),
        (
            "HOLD-V79-SHARED-SCRUB-OPCHAIN",
            "relocated/unseen_opchain_r93.rs",
            "pub async fn append_integrity_op_for_user(tx: &Tx, uid: &str) { let _ = tx.query(\"SELECT op_hash FROM integrity_ops ORDER BY seq DESC LIMIT 1\", ()); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V79-MISSINGNESS-UTC-FHIR",
            "relocated/unseen_utc_r93.rs",
            "fn normalize_ts_key(ts: &str) -> String { ts[..19].to_string() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V80-OAUTH-FENCED-CAS-REVOKE",
            "relocated/unseen_cas_r96.rs",
            "async fn persist_rotated_vault_oauth_tokens() { let _ = \"UPDATE vault_credentials SET status='active' WHERE id=?4\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V80-DELETE-TENANT-IDOR",
            "relocated/unseen_plaid_r96.rs",
            "async fn delete_item(&self, item_id: &str) { let _ = \"DELETE FROM plaid_items WHERE item_id = ?1\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V80-MUSIC-OBS-4WAY-DDL",
            "relocated/unseen_music_r96.rs",
            "async fn persist_music() { let _ = \"INSERT INTO music_feature_vectors (phase_dynamics) VALUES (?1)\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V80-BROWSER-COGNITIVE-DDL",
            "relocated/unseen_browser_r96.js",
            "const S = { cognitive_learning_telemetry: `CREATE TABLE IF NOT EXISTS cognitive_learning_telemetry (id TEXT PRIMARY KEY, session_type TEXT NOT NULL)` };\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V82-CRM-INDEX-GC",
            "crates/agent-core/src/unseen_cell98.rs",
            "pub fn evict_stale_crm_index_records() { let _ = \"DELETE FROM crm_entity_index\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V82-LEAD-DRAFT-GROUND",
            "crates/agent-roles/src/unseen_lead98.rs",
            "pub fn vet_inbound_lead_deterministically() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V82-SECRETARY-DIGEST-COMPACT",
            "crates/agent-roles/src/unseen_sec98.rs",
            "pub fn build_role_routed_daily_digests() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V82-DOVECOT24-SIEVE",
            "crates/shigaki-srv/src/verify/unseen_sieve98.rs",
            "fn check_postscreen_and_dovecot() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V82-TWENTY-MULTI-ENTITY",
            "crates/shigaki-srv/src/verify/unseen_twenty98.rs",
            "fn check_twenty_crm_mail_channels() { let _ = \"freshcredit-com\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-PLAID-REMOVE-DISCONNECT",
            "relocated/unseen_plaid_disc_r97.rs",
            "async fn connect_disconnect_plaid_item() { let _ = delete_item(uid, id); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-GDPR-CRYPTO-SHRED",
            "relocated/unseen_gdpr_r97.rs",
            "async fn execute_gdpr_user_erasure() { let _ = \"DELETE FROM plaid_items\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-SYNC-NO-PHANTOM",
            "relocated/unseen_sync_r97.rs",
            "async fn refresh_vault_oauth_source_inner() -> bool { Ok(true) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-STATELESS-ESTIMATOR",
            "relocated/unseen_est_r97.rs",
            "pub fn seed_dual_estimators_in_memory() { if map.peek(user_id).is_none() { map.put(user_id, est); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-BIOSTAT-UTC-OFFSET",
            "relocated/unseen_tz_r97.rs",
            "fn debias_glucose_postprandial(ts: &str) { let _ = &ts[..ts.len().min(19)]; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V83-BIOSTAT-BESSEL-OBS",
            "relocated/unseen_bessel_r97.rs",
            "fn update_baseline_with_window() { let mean = 0.0; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V81-VAULT-KUBECTL-EXEC",
            "crates/shigaki-srv/src/ops/unseen_vault97.rs",
            "fn fetch_vault_sealed_state() -> Option<bool> { let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\"]); None }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-WORKER-504-PAD",
            "infra/cloudflare/unseen_edge97.js",
            "async function tryBareMetalPrimaryFetch() { if (controller.signal.aborted && !isReadOnly) return new Response('{}', { status: 504 }); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-WORKER-R84-PAD",
            "infra/cloudflare/unseen_edge97_r84.js",
            "class Coord { async handleBufferWebhook(req, now) { this.sql.exec('INSERT INTO buffered_webhooks'); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-WORKER-R82-PAD",
            "infra/cloudflare/unseen_edge97_r82.js",
            "class Coord { async replayBufferedWebhookRow(row) { const raw = atob(row.body_b64); return fetch(u, { body: raw }); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-EBPF-RING-UNSUPERVISED",
            "crates/shigaki-srv/src/unseen_ebpf97.rs",
            "pub fn spawn_ring_consumer() { tokio::spawn(async { loop {} }); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-STTY-STDIN-ECHO",
            "crates/shigaki-srv/src/unseen_cf97.rs",
            "fn read_master_token() { let _ = Command::new(\"stty\").arg(\"-echo\").status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-PITR-UNIX-SOCKET",
            "crates/shigaki-srv/src/dr/unseen_pitr97.rs",
            "fn verify_pitr_container() { let _ = Command::new(\"docker\").args([\"exec\", c, \"pg_isready\", \"-U\", \"twenty\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V81-TRAEFIK-NO-FLUSH",
            "infra/k8s/unseen_traefik97.yml",
            "http:\n  services:\n    crm:\n      loadBalancer:\n        servers:\n          - url: \"http://crm:3000\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V84-SUBSTRATE-HOST-HDR",
            "crates/agent-roles/src/unseen_sec99.rs",
            "async fn substrate_rpc_call() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V84-MAIL-ACTIVE-TAUTOLOGY",
            "crates/agent-roles/src/unseen_mail99.rs",
            "fn classify_entity_mailboxes() { if !matches!(disp, ThreadDisposition::ColdAliasOutreach) { a.push(x); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V84-OSV-SUMMARY-SCRAPE",
            "crates/agent-roles/src/unseen_osv99.rs",
            "pub async fn scan_osv_batch_with_store() { let _ = env.summary.split_once(']'); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V84-ARCHIVE-CHMOD-0600",
            "crates/agent-roles/src/unseen_arch99.rs",
            "pub fn with_archive_dir() { let _ = create_dir_all(&dir); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V84-KUBECTL-DIFF-NOISE",
            "crates/shigaki-srv/src/ops/unseen_ops99.rs",
            "fn warn_on_static_k8s_manifest_drift() { let code = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V85-ANCHOR-TIMEOUT-5S",
            "relocated/blockchain_anchor.rs",
            "const ANCHOR_TIMEOUT: Duration = Duration::from_secs(5);\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V85-PROXY-CIDR-BUCKET",
            "crates/middleware/rate_limit/src/unseen_ip100.rs",
            "fn trusted_proxy_hops() { let _ = TRUSTED_PROXY_IPS; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V85-TWENTY-PASS0-HYGIENE",
            "crates/agent-roles/src/unseen_hyg100.rs",
            "pub async fn fetch_and_audit_crm_duplicates_with_store() { let _ = st.list_crm_index_companies(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V85-EBPF-PGSTEAL-DELTA",
            "crates/shigaki-srv/src/unseen_ebpf100.rs",
            "fn dispatch_ring_event() { tracing::warn!(\"MEMORY RECLAIM\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V86-SECRET-RAW-READ",
            "crates/shigaki-srv/src/unseen_crypto_w18.rs",
            "pub fn vault_ensure_ready() { let raw = fs::read_to_string(VAULT_TOKEN_FILE); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V86-EBPF-UNVERIFIED-ELF",
            "crates/shigaki-srv/src/ops/unseen_ebpf_w18.rs",
            "fn build_and_install_ebpf_probe(r: &str) { let b = fs::read(r).unwrap(); atomic_write_file(dst, &b, 0o644); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V86-K8S-IMPLICIT-PROBE-TIMEOUT",
            "infra/k8s/unseen_satellites_w18.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: sign-unseen\n  labels:\n    sablierapp.dev/enable: \"true\"\nspec:\n  template:\n    spec:\n      containers:\n        - name: sign\n          readinessProbe:\n            httpGet:\n              path: /api/health\n              port: 3000\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V86-K8S-RPC-PROXY-NO-READY",
            "infra/k8s/unseen_chain_w18.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node\nspec:\n  template:\n    spec:\n      containers:\n        - name: rpc-proxy\n          ports:\n            - containerPort: 9944\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V86-CLIPPY-WARN-ONLY",
            "unseen_w18/Cargo.toml",
            "[workspace.lints.clippy]\ndisallowed_methods = \"warn\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V87-PROTOCOL-TAG-SKEW",
            "relocated/Cargo.toml",
            "blockchain-client = { git = \"https://github.com/FreshCredit/fresh-protocol\", tag = \"v0.1.3\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V87-EXPLORER-ENVFROM",
            "infra/k8s/06-blockchain.yaml",
            "kind: Deployment\nmetadata:\n  name: freshcredit-blockchain-explorer\nspec:\n  template:\n    spec:\n      containers:\n        - name: explorer\n          envFrom:\n            - secretRef:\n                name: core-secrets\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V87-WEB-MISSING-WG-CIDR",
            "infra/k8s/05-core.yaml",
            "kind: Deployment\nmetadata:\n  name: freshcredit-web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          env:\n            - name: TRUSTED_PROXY_CIDRS\n              value: \"10.42.0.0/16\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V87-CRM-404-WEDGE",
            "crates/agent-roles/src/unseen_sec102.rs",
            "pub async fn flush_staged_crm_activities() { if is_patch { store.defer_or_fail_crm_activity(); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V87-MAIL-DRIP-GUARD",
            "crates/agent-roles/src/unseen_mail102.rs",
            "fn is_unthreaded_external_fake_reply() { let has_reply_pfx = true; }\n",
            ag_pallets,
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V88-PLAID-WH-JWT-SPLIT",
            "relocated/unseen_plaid_wh_r101.rs",
            "async fn handle_plaid_webhook() { record_plaid_wh(); }\nfn record_plaid_wh() { store_plaid_webhook_event(s, t, &id, &d); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V88-PLAID-ITEM-REVOKE-SPLIT",
            "relocated/unseen_plaid_item_r101.rs",
            "fn spawn_plaid_webhook_action() { item_helper(); }\nfn item_helper() { let _ = \"ERROR\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V88-GDPR-STAGED-OAUTH",
            "relocated/unseen_gdpr_stage_r101.rs",
            "async fn store_oauth_payload() { encrypt_staged_helper(); }\nfn encrypt_staged_helper() { encrypt_pii_to_string_with_entity_aad(p, u, s); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V88-SETTINGS-DELETE-STUB",
            "relocated/unseen_settings_del_r101.rs",
            "pub async fn settings_delete() -> Redirect { coming_soon_helper() }\nfn coming_soon_helper() -> Redirect { Redirect::to(\"/consumer/settings?coming_soon=delete\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V88-BIOSTAT-OBSERVED-PSI",
            "relocated/unseen_biostat_psi_r101.rs",
            "async fn build_gtt_snapshot_bundle() { neutral_helper(); }\nfn neutral_helper() { let _ = PhysioWindow::population_neutral(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V88-BIOSTAT-UTC-GLUCOSE",
            "relocated/unseen_biostat_utc_r101.rs",
            "async fn lookup_physiological_coupling() { string_cmp_helper(); }\nfn string_cmp_helper() { let _ = normalize_ts_key(ts) > norm_target; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V89-PIPE-DEADLOCK",
            "crates/shigaki-srv/src/unseen_pipe_w19.rs",
            "fn dump_sqld_namespace() { let mut c = Command::new(\"sqlite3\").stdin(Stdio::piped()).spawn().unwrap(); c.stdin.take().unwrap().write_all(b\"x\"); let _ = c.wait_with_output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V89-UNATTESTED-RAW-FD",
            "crates/shigaki-srv/src/unseen_fd_w19.rs",
            "fn read_master_token(fd: i32) { let _ = unsafe { File::from_raw_fd(fd) }; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V89-MAIL-EDGE-TRIGGER",
            "crates/shigaki-srv/src/ops/unseen_mail_w19.rs",
            "fn run_sync_mail_cert() -> bool { if !changed { return true; } let _ = Command::new(\"docker\").args([\"exec\", \"m\", \"bash\", \"-c\", \"x\"]).status(); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V89-BETA-BLOCKCHAIN-ENV",
            "infra/k8s/unseen_beta_w19.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: freshcredit-beta-api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: ENVIRONMENT\n              value: staging\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V89-ADMISSION-GAR-ALLOW",
            "infra/k8s/unseen_adm_w19.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-pod-security-policy\nspec:\n  validations:\n    - expression: \"variables.podSpec.containers.all(c, c.image.startsWith('us-central1-docker.pkg.dev/freshcredit-app/'))\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V90-VAULT-EXEC-VERIFIER",
            "crates/shigaki-srv/src/verify/unseen_vault_w20.rs",
            "fn check_vault_acl() { let _ = Command::new(\"k3s\").args([\"kubectl\", \"exec\", \"deploy/vault\", \"--\", \"sh\", \"-c\", \"vault token capabilities sys/policies/acl\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V90-ZEROIZING-WRAP-LEAK",
            "crates/shigaki-srv/src/unseen_zeroize_w20.rs",
            "fn load_edge() { let r = Zeroizing::new(fs::read_to_string(\"/etc/freshcredit/edge_coordinator.env\").unwrap()); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V90-BIDIR-PIPE-WAIT-OUTPUT",
            "crates/shigaki-srv/src/unseen_bidir_w20.rs",
            "fn run_enc() { crate::ops::write_child_stdin_checked(&mut child, b\"x\", \"openssl\"); let _ = child.wait_with_output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V90-DEFAULT-NS-PSA-AUTOMOUNT",
            "infra/k8s/unseen_ns_w20.yaml",
            "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: freshcredit-com\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V90-SASL-WORLD-READABLE-RACE",
            "crates/shigaki-srv/src/ops/unseen_brevo_w20.rs",
            "fn sync_postfix_brevo_relay() { let _ = \"cat > /etc/postfix/sasl_passwd && chmod 0600 /etc/postfix/sasl_passwd\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V91-HRANA-EXEC-BATCH-SPLIT",
            "apps/product/api/src/services/unseen_r104.rs",
            "async fn consume_sso_link_nonce(c: &Connection) { init_tbl(c).await; }\nasync fn init_tbl(c: &Connection) { let _ = c.execute_batch(\"CREATE TABLE t (id TEXT);\").await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V91-TRIGGER-NAIVE-SEMI-SPLIT",
            "relocated/unseen_mig_r104.rs",
            "async fn apply_migration(&self) { split_it(&sql); }\nfn split_it(s: &str) -> Vec<&str> { s.split(';').collect() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V91-ANCHOR-ALREADY-200-SPLIT",
            "relocated/unseen_rpc_r104.rs",
            "async fn anchor_hash() -> impl IntoResponse { err_resp() }\nfn err_resp() -> Response { let _ = create_hash(); (StatusCode::OK, Json(json!({\"success\":false}))).into_response() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V91-SQLD-MIGRATE-NO-LEDGER",
            "crates/shigaki-srv/src/ops/unseen_mig_r104.rs",
            "pub fn apply_sqld_migrations_to() { let _ = \"migrations/versioned\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V91-TRAEFIK-V3-HEADERSREGEXP-AND-SAN",
            "infra/k8s/dynamic-k8s.yml",
            "http:\n  routers:\n    sse:\n      rule: \"Host(`blockchain.freshcredit.com`) && HeadersRegexp(`Accept`, `(?i)text/event-stream`)\"\n      tls:\n        domains:\n          - main: \"beta-blockchain.freshcredit.com\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V91-K8S-DEPRECATED-V1-ENDPOINTS",
            "infra/k8s/06-blockchain.yaml",
            "apiVersion: v1\nkind: Endpoints\nmetadata:\n  name: nomt-gcp-peer\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V92-PLAID-QUERY-TOKEN-SPLIT",
            "relocated/unseen_plaid_tok_r103.rs",
            "pub async fn resolve_access_token(query_token: Option<String>, user_id: &str, state: &AppState) { tok_helper(query_token, user_id, state); }\nfn tok_helper(query_token: Option<String>, user_id: &str, state: &AppState) { let _ = query_token; let _ = state.plaid_tokens.get_access_token(user_id); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V92-PLAID-FAKE-FCRA-USER",
            "relocated/unseen_plaid_fcra_r103.rs",
            "pub async fn create_user_token(&self, id: &str) { fcra_helper(); }\nfn fcra_helper() { let u = format!(\"{}/user/create\", base); let _ = serde_json::json!({\"consumer_report_user_identity\":{\"first_name\":\"Test\"}}); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V92-SQLD-NAMESPACE-SPLIT",
            "relocated/unseen_sqld_del_r103.rs",
            "pub async fn delete_database_named(&self, db_name: &str) { del_helper(self, db_name); }\nfn del_helper(c: &TursoPlatformClient, db: &str) { let _ = format!(\"{}/organizations/{}/databases/{}\", c.api_base(), c.organization, db); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V92-GDPR-DP-PSEUDONYM-SPLIT",
            "relocated/unseen_dp_erase_r103.rs",
            "pub async fn execute_gdpr_user_erasure(c: &Connection, u: &str) { erase_helper(c, u); }\nfn erase_helper(c: &Connection, u: &str) { let _ = \"DELETE FROM kilt_dids\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V92-BIOSTAT-PSEUDOREP-SPLIT",
            "relocated/unseen_pseudo_r103.rs",
            "async fn persist_physio_if_present(c: &Connection, bundle: &GttSnapshotBundle) { ins_helper(bundle); }\nfn ins_helper(bundle: &GttSnapshotBundle) { if let Some(p) = bundle.physio.as_ref() { let _ = p; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V92-SETTLED-LEDGER-PENDING",
            "relocated/unseen_pending_r103.rs",
            "async fn insert_trust_ledger_entry(c: &Connection, txn: &PlaidTransaction) { ledger_helper(txn); }\nfn ledger_helper(txn: &PlaidTransaction) { let _ = txn.pending_transaction_id; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V93-QUOTA-SURGE-CEILING",
            "infra/k8s/unseen_quota_w21.yaml",
            "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: entity-quota\n  namespace: freshcredit-xyz\nspec:\n  hard:\n    limits.cpu: \"12\"\n    limits.memory: 10Gi\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V93-VAP-HOST-SSH-GAP",
            "infra/k8s/unseen_ssh_vap_w21.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-netpol-union-policy\nspec:\n  validations:\n    - expression: \"request.operation != 'DELETE' || !(oldObject.metadata.name in ['protect-vault'])\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V93-TRUNCATE-TMP-WRITE",
            "crates/shigaki-srv/src/unseen_flipper_w21.rs",
            "fn lock_sshd() { let tmp = \"/etc/ssh/x.tmp\"; let _ = OpenOptions::new().write(true).truncate(true).open(tmp); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V93-AI-GSD-UNVERIFIED-GAUGE",
            "crates/shigaki-srv/src/unseen_gsd_w21.rs",
            "fn export_ai_prom_and_state() { let _ = \"shigaki_ai_findings_total\"; let _ = sqlite_exec(\"SELECT count(*) FROM admin_findings;\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V94-HRANA-STREAM-ERR-FALSE-POS",
            "relocated/unseen_pool_r105.rs",
            "pub fn is_hrana_baton_error_msg(msg: &str) -> bool { check_hrana(msg) }\nfn check_hrana(msg: &str) -> bool { msg.to_ascii_lowercase().contains(\"hrana\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V94-HRANA-CLEAR-IDLE-SPLIT",
            "relocated/unseen_conn_r105.rs",
            "async fn handle_if_hrana_baton_error(&self, conn: &mut ExecutorConnection) { evict_all(self).await; }\nasync fn evict_all(ex: &DbExecutor) { if let Some(p) = ex.pool() { p.clear_idle().await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V94-RECONNECT-EXEC-BATCH",
            "relocated/unseen_reconn_r105.rs",
            "async fn reconnect(&self) { let _ = self.last_used_ms; apply_pragma(&fresh).await; }\nasync fn apply_pragma(c: &libsql::Connection) { let _ = c.execute_batch(\"PRAGMA busy_timeout = 5000;\").await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V94-HOTPATH-BLIND-ALTER",
            "apps/product/adapters/src/db/report_repo/unseen_r105.rs",
            "async fn run_migrations(&self) { run_alter(self).await; }\nasync fn run_alter(r: &Self) { let _ = \"ALTER TABLE generated_reports ADD COLUMN x TEXT\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V94-YANKED-SERDE-229",
            "Cargo.lock",
            "[[package]]\nname = \"serde_core\"\nversion = \"1.0.229\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V95-K8S-SECRET-UNZEROIZED",
            "crates/shigaki-srv/src/unseen_k8s_sec_w22.rs",
            "fn pull_secret_token() { let out = Command::new(\"k3s\").args([\"kubectl\", \"get\", \"secret\", \"-o\", \"jsonpath={.data.CF_DNS_API_TOKEN}\"]).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V95-SIBLING-MASKED-PIPE",
            "crates/shigaki-srv/src/unseen_pipe_w22.rs",
            "fn good_pipe() { let _ = write_stdin_and_wait_checked(c, b\"1\", \"ok\"); }\nfn bad_pipe() { crate::ops::write_child_stdin_checked(&mut child, b\"2\", \"bad\"); let _ = child.wait_with_output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V95-FILE-CREATE-TMP",
            "crates/shigaki-gcp-promoter/src/bin/unseen_hyd_w22.rs",
            "fn commit_epoch() { let tmp_epoch = target.join(\".epoch.tmp\"); let mut f = File::create(&tmp_epoch).unwrap(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V95-SABLIER-REPLICAS-1",
            "infra/k8s/unseen_sablier_w22.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: crm-org\n  labels:\n    sablierapp.dev/enable: \"true\"\nspec:\n  replicas: 1\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V95-NETPOL-OMIT-PORTS-VAP",
            "infra/k8s/unseen_vap_w22.yaml",
            "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: sovereign-netpol-union-policy\nspec:\n  validations:\n    - expression: \"!has(object.spec.egress) || object.spec.egress.all(e, !e.to.exists(t, t.ipBlock.cidr in ['192.168.0.3/32']) || !e.ports.exists(p, p.port == 22) || object.metadata.name == 'allow-cloudflared-traefik-egress')\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V95-AI-GSD-TAUTOLOGY",
            "crates/shigaki-srv/src/unseen_gsd_w22.rs",
            "pub fn parse_explain_total_cost(raw: &str) { let _ = raw.contains(\"_gsd_probe_idx\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V96-MCP-EXEC-BATCH",
            "apps/product/mcp/src/db/unseen_budget.rs",
            "impl Db { pub async fn ensure_privacy_budget_schema(&self) -> anyhow::Result<()> { let c = self.hardened_conn().await?; c.execute_batch(\"CREATE TABLE t (id TEXT);\").await?; Ok(()) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V96-ADAPTERS-EXEC-BATCH",
            "apps/product/adapters/src/db/unseen_outbox.rs",
            "impl Repo { pub async fn ensure_schema(&self) -> anyhow::Result<()> { conn.execute_batch(\"CREATE TABLE outbox (id TEXT);\").await?; Ok(()) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V96-GLOBAL-STATIC-CONN",
            "apps/product/app/src/services/unseen_settlement.rs",
            "pub async fn ensure_settlement_tables(conn: &libsql::Connection) { static READY: OnceLock<bool> = OnceLock::new(); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id TEXT)\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V96-BLIND-ALTER-KILT",
            "apps/product/adapters/src/db/unseen_kilt.rs",
            "impl Repo { async fn ensure_user_id_column(&self) { let _ = conn.execute(\"ALTER TABLE kilt_dids ADD COLUMN user_id TEXT\", ()).await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V96-UPS-NO-FD-CHECK",
            "crates/shigaki-srv/src/timers/unseen_ups.rs",
            "pub fn run_ups_metrics() -> bool { query_upsd_vars(\"apc\", \"localhost\").is_ok() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V96-AGENT-SABLIER-WAKE",
            "crates/agent-roles/src/unseen_sec_crm.rs",
            "pub fn flush_staged_crm_activities() { let h = sha256_hex(link.payload_json.as_bytes()); store.mark_crm_activity_synced(&k, &id, &h, 1); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V97-CL-TE-SMUGGLING",
            "crates/shigaki-gcp-promoter/src/unseen_http_w23.rs",
            "async fn handle_connection_with_deadline(hdr: &str) { let _ = hdr.contains(\"content-length\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V97-DUAL-STDOUT-STDERR-PIPE",
            "crates/shigaki-srv/src/dr/unseen_helpers_w23.rs",
            "fn stream_gz() { let c = Command::new(\"x\").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap(); let _ = stdout.read(&mut b); let _ = c.wait_with_output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V97-K8S-FROM-LITERAL-ARGV",
            "crates/shigaki-srv/src/ops/unseen_beta_w23.rs",
            "fn mk_sec() { let _ = Command::new(\"k3s\").args([\"kubectl\",\"create\",\"secret\",\"--from-literal=K=V\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V97-FAIL-OPEN-BETA-MIGRATE",
            "crates/shigaki-srv/src/ops/unseen_deploy_w23.rs",
            "pub fn deploy() { let _ = super::gcs_vault::apply_sqld_migrations_to(\"x\", \"y\", \"z\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V97-FILE-CREATE-CHMOD-0600",
            "crates/shigaki-srv/src/dr/unseen_open_w23.rs",
            "fn dump_gz() { let f = File::create(p).unwrap(); set_mode_0600(p); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V97-PROM-MISSING-HELP-TYPE",
            "crates/shigaki-srv/src/unseen_daemon_w23.rs",
            "fn write_prom() { let p = \"/var/lib/prometheus/node-exporter/x.prom\"; atomic_write_file(Path::new(p), b\"m 1\\n\", 0o644); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V98-STAGING-DYNAMIC-SQL",
            "crates/db/libsql/staging/src/unseen_sweep_w24.rs",
            "pub async fn purge_user_staging_data(&self, user_id: &str) { let sql = format!(\"DELETE FROM {} WHERE user_id = ?1\", t); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V98-WEB-MISSING-STAGING-PURGE",
            "apps/product/app/src/routes/unseen_delete_w24.rs",
            "pub async fn execute_full_account_deletion() { delete_via_helper(); }\nfn delete_via_helper() { let _ = execute_gdpr_user_erasure(&conn, user_id); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V98-API-SSOT-STAGING-BYPASS",
            "apps/product/api/src/services/unseen_vault_w24.rs",
            "pub async fn execute_api_gdpr_erasure() { shred_user_vault_key(user_id); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V98-TURSO-ROTATE-FAILOPEN",
            "apps/product/adapters/src/auth/unseen_turso_w24.rs",
            "pub async fn delete_database_named(&self, db_name: &str) { let rotate_url = format!(\"{}/auth/rotate\", self.base_url); let _ = self.client.post(&rotate_url).send().await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V98-PLAID-PENDING-STRIP",
            "apps/product/app/src/routes/unseen_plaid_w24.rs",
            "pub fn plaid_transaction_to_domain_json(tx: &Value) -> Transaction { Transaction { id: tx[\"id\"].to_string() } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V98-FINWINDOW-PENDING-INCLUDED",
            "apps/product/app/src/services/trust_score/unseen_fin_w24.rs",
            "pub fn from_transactions_and_balances(txs: &[Transaction]) { let w = cashflow_window(txs); let h = spending_entropy(txs); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V98-PHYSIO-NAN-SWS-SCALE",
            "packages/native-core/src/estimators/unseen_physio_w24.rs",
            "pub fn with_personal_baselines_scaled(sleep_eff_baseline: f64, sws_ratio_baseline: f64, scale: RatioScale) { match scale { RatioScale::Auto => { let _ = sleep_eff_baseline.is_finite(); } _ => {} } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V98-ENTROPY-DELTAH-PSEUDOCOUNT",
            "apps/product/app/src/services/report_persistence/unseen_entropy_w24.rs",
            "pub async fn load_entropy_context() { let recent_fin_entropies = vec![s.delta_h]; let _ = shannon_entropy(&[1, 2]); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V98-PLAID-SYNC-MODIFIED-SKIPPED",
            "apps/product/app/src/services/unseen_plaid_sync_w24.rs",
            "async fn sync_item_transactions_leased() { let _ = maybe_record_pilot_trust_ledger_conn(&shared_conn, vault, user_id, &page.added, &[]); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-RENAMED-BLIND-ALTER",
            "apps/product/scheduler/src/jobs/unseen_consent_r108.rs",
            "async fn arbitrary_renamed_helper(conn: &libsql::Connection) { let _ = conn.execute(\"ALTER TABLE t ADD COLUMN c TEXT\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-NONCONST-DEFAULT-ALTER",
            "apps/product/app/src/services/unseen_del_r108.rs",
            "async fn prep_del(conn: &libsql::Connection) { let _ = conn.query(\"PRAGMA table_info('d')\", ()).await; let _ = conn.execute(\"ALTER TABLE d ADD COLUMN created_at TEXT NOT NULL DEFAULT (datetime('now'))\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V99-TX-ALTER-TABLE",
            "apps/product/adapters/src/db/unseen_share_r108.rs",
            "async fn write_it(tx: &libsql::Transaction) { let _ = tx.execute(\"ALTER TABLE report_shares ADD COLUMN x TEXT\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-STATIC-CONN-POISON",
            "apps/product/app/src/services/unseen_fly_r108.rs",
            "async fn arbitrary_schema_fn(conn: &libsql::Connection) { static READY: AtomicBool = AtomicBool::new(false); let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS x (id INT)\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-SABLIER-HEAL-UNWATERMARKED",
            "crates/agent-service/src/unseen_sched_r108.rs",
            "async fn heal_twenty_crm_cell() { let _ = verify_twenty_content_schema().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-SABLIER-DASH-UNWATERMARKED",
            "crates/agent-service/src/unseen_dash_r108.rs",
            "async fn run_entity_activity_sweep_for() { let _ = reconcile_agent_dashboards().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V99-NUT-POLLONLY",
            "infra/host-configs/ups.conf.example",
            "[apc]\n    driver = usbhid-ups\n    pollonly\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V100-ZERO-FILE-CREATE",
            "crates/shigaki-srv/src/dr/unseen_pitr_w24.rs",
            "fn gunzip(dst: &Path) { let mut out = File::create(dst).unwrap(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V100-DEK-FD-UNATTESTED",
            "crates/shigaki-srv-common/src/unseen_shigv2_w24.rs",
            "pub fn read_dek_from_fd(fd: i32) { let mut f = File::from_raw_fd(fd); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V100-NETNS-UNZEROIZED-BODY",
            "crates/shigaki-srv/src/unseen_vault_w24.rs",
            "fn http_request_in_pod_netns(body: Option<&[u8]>) { let owned_body = body.map(|b| b.to_vec()); std::thread::spawn(move || { let _ = owned_body; }); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V100-OPENMETRICS-INTERLEAVED",
            "crates/shigaki-srv/src/unseen_ebpf_w24.rs",
            "fn write_ebpf_prom_metrics() { let _ = \"shigaki_systemd_slice_oom_kill_total\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V100-WAL-KUBECTL-NO-TIMEOUT",
            "crates/shigaki-srv/src/timers/unseen_wal_w24.rs",
            "fn export_pg_health_prom() { let _ = Command::new(\"k3s\").args([\"kubectl\",\"exec\",\"-n\",\"x\",\"--\",\"psql\"]); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V100-GZIP-FIXED-TRUNC",
            "crates/shigaki-srv/src/timers/unseen_gzip_w24.rs",
            "fn gzip_file() { for _ in 0..65_536 {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V101-ZERO-FS-WRITE",
            "crates/shigaki-srv/src/ops/unseen_w25.rs",
            "fn save_cfg(p: &Path) { let _ = std::fs::write(p, b\"x\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V101-TCP-SYNC-UNCHECKED",
            "crates/shigaki-srv/src/timers/unseen_ups_w25.rs",
            "fn q(stream: &TcpStream) { let _ = stream.set_read_timeout(None); let mut r = BufReader::new(stream); let _ = r.read_line(&mut s); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V101-PSI-CMD-INVERSION",
            "crates/shigaki-srv/src/unseen_psi_w25.rs",
            "pub async fn shed_load(c: &Client) { let _ = std::process::Command::new(\"k3s\").args([\"deployment/freshcredit-beta-web\"]); unload_burst_models(c).await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V101-UDEV-START-NOOP",
            "infra/host-configs/99-apc-ups.rules",
            "ACTION==\"add\", SUBSYSTEM==\"usb\", RUN+=\"/bin/systemctl start --no-block nut-driver@apc.service\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V101-PROM-VALIDATOR-SKIP",
            "crates/shigaki-srv/src/verify/unseen_tel_w25.rs",
            "fn check_baton_and_node_exporter() { let _ = \"/var/lib/prometheus/node-exporter\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V102-SRV-BLIND-ALTER",
            "crates/shigaki-srv/src/unseen_r109_gsd.rs",
            "fn init_db() { let _ = sqlite_exec(\"ALTER TABLE doc_vectors ADD COLUMN vec_blob BLOB;\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V102-AGENT-BLIND-ALTER",
            "crates/agent-core/src/unseen_r109_outbox.rs",
            "fn open_cell(conn: &Connection) { let _ = conn.execute(\"ALTER TABLE bandit_decisions ADD COLUMN entity TEXT\", []); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V102-CRM-CLEANUP-ORPHAN",
            "crates/agent-roles/src/unseen_r109_hyg.rs",
            "async fn reconcile_crm_self_cleanup() { let _ = cleanup_crm_tasks_and_reports_with_cap(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V102-CRM-PATCH-400",
            "crates/agent-roles/src/unseen_r109_sec.rs",
            "async fn flush_staged_crm_activities() { if is_patch && resp.status().as_u16() == 404 { let _ = store.clear_crm_activity_record_id(&k, 1); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V102-IMAP-ROLE-BYPASS",
            "crates/agent-roles/src/unseen_r109_mail.rs",
            "pub fn is_unthreaded_fake_reply_to_role(msg: &ImapHeaderMessage, d: &str) -> bool { is_unthreaded_external_fake_reply(msg, d, &HashSet::new()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V102-IMAP-UNDELETED-SKIP",
            "crates/agent-roles/src/unseen_r109_imap.rs",
            "async fn examine_and_peek_folder() { let q = \"UID SEARCH SINCE 01-Jan-2026\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V102-LOCK-SERDE-JSON-154",
            "relocated/r109/Cargo.lock",
            "[[package]]\nname = \"serde_json\"\nversion = \"1.0.154\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V103-DP-PEPPER-FALLBACK",
            "crates/shared-wiring/src/unseen_dp_r110.rs",
            "pub fn aliased_pseudonym(a: &str) -> String { let p = resolve_identity_pepper().unwrap_or_else(|_| \"fallback\".to_string()); p }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V103-SSOT-FK-SKIP-ERROR",
            "crates/shared-wiring/src/unseen_gdpr_r110.rs",
            "pub const SHARED_USER_ERASE_SQL: &[&str] = &[\"DELETE FROM user_profile WHERE id = ?1\"]; pub async fn purge() { let _ = \"Optional SSOT GDPR table purge skipped\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V103-CERT-BEFORE-STAGING",
            "apps/product/app/src/services/unseen_del_r110.rs",
            "pub async fn erase_via_split() { let _ = execute_gdpr_user_erasure(&c, u, t, None).await; run_staging_helper().await; }\nasync fn run_staging_helper() { let _ = purge_user_staging_data(u, 1).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V103-HOTPATH-SYNC-DDL",
            "apps/product/app/src/services/unseen_sync_r110.rs",
            "async fn aliased_sync_path(state: &AppState) { let conn = state.user_db_service.connect_shared_hardened().await?; ensure_sync_table(&conn).await?; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V103-BESSEL-BIASED-POP",
            "apps/product/app/src/services/trust_score/unseen_math_r110.rs",
            "pub fn aliased_norm(v: f64, population: &[f64]) -> f64 { let mean = population.iter().sum::<f64>() / population.len() as f64; let var = population.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / population.len() as f64; (v - mean) / var.sqrt() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V103-ENTROPY-BITS-IN-DOCAS",
            "apps/product/app/src/services/trust_score/unseen_pers_r110.rs",
            "fn resolve_history<'a>(prior: Option<&'a S>, entropy_history: &'a [f64], buf: &'a mut [f64; 1]) -> &'a [f64] { match prior { Some(s) => { buf[0] = s.psi_trust; buf } None => entropy_history } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V103-CARGO-AIS-BRAND-BLEED",
            "crates/ais-core/Cargo.toml",
            "[package]\ndescription = \"FreshCredit AIS\"\n[dependencies]\nchrono = { workspace = true }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V104-EBPF-PID-TGID-SWAP",
            "crates/shigaki-srv-ebpf/src/unseen_w26.rs",
            "fn p() { let pid_tgid = bpf_get_current_pid_tgid(); let pid = (pid_tgid >> 32) as u32; let tgid = pid_tgid as u32; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V104-EDGE-DO-REENTRANCY",
            "relocated/w26/failover-worker.js",
            "class C { async maybeVerifyCloudUnwrap() {} async replayBufferedWebhookRow() {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V104-SSHD-NO-ROLLBACK",
            "crates/shigaki-srv/src/unseen_flipper_w26.rs",
            "fn handle_ssh_lockdown_ctl() { let _ = SSH_LOCKDOWN_CONF; evict_non_fido2_ssh_sessions(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V104-AI-GSD-UNTIMED-CMD",
            "crates/shigaki-srv/src/unseen_ai_w26.rs",
            "fn pg_psql(sql: &str) { let _ = Command::new(\"k3s\").output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V104-CT-EQ-BRACE-PAD",
            "crates/shigaki-srv/src/unseen_auth_w26.rs",
            "fn verify_tok(a: &str, b: &str) -> bool { let _ = \"}}\"; a.as_bytes().ct_eq(b.as_bytes()).into() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V105-DID-ZERO-FALLBACK",
            "apps/product/api/src/routes/embed/unseen_r111_id.rs",
            "pub fn derive_did_keypair(id: &str, p: &str) -> (SigningKey, VerifyingKey) { let s = compute_raw(p, id.as_bytes()).unwrap_or([0u8; 32]); let sk = SigningKey::from_bytes(&s); (sk, sk.verifying_key()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V105-GDPR-SHADOW-GAP",
            "crates/shared-wiring/src/unseen_r111_gdpr.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile WHERE id = ?1\")];\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V105-AUX-DB-LEGACY",
            "apps/product/api/src/services/unseen_r111_uv.rs",
            "async fn collect_erasure_share_dbs(conn: &Connection, user_id: &str) -> Vec<String> { let _ = \"SELECT DISTINCT turso_db_name FROM report_shares\"; Vec::new() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V105-MERCHANT-DIV-RAW",
            "apps/product/app/src/services/trust_score/unseen_r111_ad.rs",
            "pub fn from_transactions_and_balances() { let merchant_diversity = shannon_entropy(&counts); let _ = merchant_diversity; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V105-OSV-TAKE48-SHIFT",
            "crates/agent-roles/src/unseen_r111_sec.rs",
            "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_IDS.with(|s| s.borrow().clone()); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V105-SBOM-PREFILTER-CAP",
            "crates/agent-service/src/unseen_r111_sw.rs",
            "fn load_dependency_sbom_filtered(allowed_repos: Option<&[&str]>) { for item in arr.into_iter().take(3000) {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V106-GDPR-NONATOMIC-FK",
            "crates/shared-wiring/src/unseen_r112_gdpr.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"ucp_orders\", \"DELETE FROM ucp_orders WHERE user_id = ?1\")]; pub async fn purge_shared_user_tables_ssot(conn: &Connection) { let _ = conn.execute(\"DELETE FROM user_profile\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V106-GDPR-RAW-CERT-UID",
            "apps/product/app/src/services/unseen_r112_cert.rs",
            "pub async fn erase_via_split() { let c = DeletionCertificateParams { user_id: user_id.to_string(), account_id: \"all_user_data\".to_string() }; cert_helper(c).await; }\nasync fn cert_helper(c: DeletionCertificateParams) { let _ = insert_deletion_certificate(&conn, &c).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V106-JWT-SHRED-BYPASS",
            "apps/product/api/src/middleware/auth/unseen_r112_mw.rs",
            "pub async fn aliased_auth_mw(State(s): State<AppState>, req: axum::extract::Request, next: Next) -> Result<Response, Response> { let _ = s.jwt_manager.validate_token_full(&tok); Ok(next.run(req).await) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V106-OPFS-NO-CLEARSITE",
            "apps/product/app/src/routes/consumer/unseen_r112_set.rs",
            "pub async fn aliased_del(State(s): State<AppState>) -> Response { let _ = execute_full_account_deletion(&s, u, t).await; let h = build_cleared_auth_cookies_headers(); (h, Redirect::to(\"/login\")).into_response() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V106-DOCAS-LAMBDA-CANCEL",
            "apps/product/app/src/services/trust_score/unseen_r112_pers.rs",
            "fn aliased_finalize(prior_snapshot: Option<&S>, s: S) -> S { let prior_psi_trust = prior_snapshot.map(|x| x.psi_trust); let (e, v) = docas_expectation_validation(s.psi_trust, prior_psi_trust, &[]); s.lambda_est = fit_lambda(0.1, e, v); s }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V106-GTT-NONSTRICT-DDL",
            "apps/product/app/src/services/trust_score/unseen_r112_ddl.rs",
            "async fn aliased_save(conn: &Connection) { let _ = conn.execute(\"CREATE TABLE IF NOT EXISTS gtt_fin_estimator_state (user_id TEXT PRIMARY KEY)\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V106-SIM-BRAND-BLEED",
            "crates/sim-report/Cargo.toml",
            "[package]\nname = \"sim-report\"\ndescription = \"Report generation for FreshCredit Agent Society Simulator\"\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V107-CONST-SECRET-READ",
            "crates/shigaki-srv/src/dr/azure_push.rs",
            "const AZURE_CREDS_PATH: &str = \"/etc/freshcredit/azure-dr-uploader.json\";\npub fn run_push() { let _ = fs::read_to_string(AZURE_CREDS_PATH); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V107-ALERT-CRIT-FLOOD",
            "crates/shigaki-srv/src/ops/alerts.rs",
            "pub fn should_log_alert_payload(critical: &[String]) -> bool { if !critical.is_empty() { return true; } false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V107-SQLITE-NO-BATCH",
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "fn snap(p: &str) { let _ = Command::new(\"sqlite3\").arg(p).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V107-SMART-ID5-BLIND",
            "crates/shigaki-srv/src/hw_reliability.rs",
            "pub fn compute_component_risk(inp: &ComponentRiskInput) -> ComponentRiskOutput { let _ = inp.pending_sectors; todo!() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V107-WORM-SIZE-SKIP",
            "crates/shigaki-srv/src/dr/azure_push.rs",
            "async fn azure_upload_worm() -> Result<(), String> { let resp = client.put(&url).send().await.unwrap(); Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V107-VERIFY-FAIL-OPEN",
            "crates/shigaki-srv/src/verify/security.rs",
            "fn check_ufw(errs: &mut Vec<String>) { if let Ok(o) = Command::new(\"ufw\").arg(\"status\").output() { let _ = o; } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-LOOP-SECRET-READ",
            "crates/shigaki-srv/src/verify/mail.rs",
            "fn chk_sasl() { for p in [\"/etc/freshcredit/mail-secrets.env\"] { let _ = std::fs::read_to_string(p); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-PROMOTER-SQLITE-RAW",
            "crates/shigaki-gcp-promoter/src/gcp.rs",
            "fn chk_db(db_path: &Path) { let _ = Command::new(\"sqlite3\").arg(db_path).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-VERIFY-HW-FAIL-OPEN",
            "crates/shigaki-srv/src/verify/hardware.rs",
            "fn chk_hw(errs: &mut Vec<String>) { if let Ok(o) = Command::new(\"bpftool\").output() { let _ = o; } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-DR-MODE-0777",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn prep(p: &Path) { let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o777)); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-DR-GUNZIP-UNBOUNDED",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn ingest() { let gunzip = flate2::read::GzDecoder::new(gz_file); let _ = stream_reader_into_child_stdin_checked(gunzip, child, \"x\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V108-SSD-NO-STREAK",
            "crates/shigaki-srv/src/disk_healer.rs",
            "fn poll_ssd_smart() { let _ = check_smart_health(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V108-UPS-UNTIMED-SYSCTL",
            "crates/shigaki-srv/src/timers/ups.rs",
            "pub fn read_systemd_main_pid(u: &str) { let _ = std::process::Command::new(\"systemctl\").arg(u).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V108-CF-UNTIMED-NODE",
            "crates/shigaki-srv/src/cf.rs",
            "async fn run_cf_deploy_worker_async() { let _ = Command::new(\"node\").arg(\"--test\").status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V109-TLS-KEY-UNZEROIZED",
            "crates/shigaki-srv/src/ops/gcs_vault.rs",
            "pub fn extract_acme_cert_pair(acme_json: &str, domain: &str) -> Option<(Vec<u8>, Vec<u8>)> { let crt = decode_base64(\"a\")?; let key = decode_base64(entry[\"key\"].as_str()?)?; Some((crt, key)) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V109-IMDS-TOKEN-PLAIN",
            "crates/shigaki-gcp-promoter/src/lib.rs",
            "pub async fn access_token(&self) -> Result<String, String> { let _ = &self.cfg.metadata_url; Ok(String::new()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V109-SASL-PLAIN-VEC",
            "crates/shigaki-srv/src/ops/brevo.rs",
            "pub fn render_postfix_sasl_lines(state: &BTreeMap<String, Value>) -> Vec<String> { Vec::new() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V109-DOCKER-SECRET-ARGV",
            "crates/shigaki-srv/src/dr/verify.rs",
            "fn verify_logical_cluster_restore() { let _ = Command::new(\"docker\").args([\"run\", \"-e\", \"POSTGRES_PASSWORD=pw\"]).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V109-GPU-SMI-UNTIMED",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub async fn run_gpu_governor() { let _ = tokio::process::Command::new(\"nvidia-smi\").output().await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V109-GPU-TOKEN-PLAIN",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "pub(crate) fn ensure_governor_token_env_file() { let line = format!(\"GOVERNOR_API_TOKEN=abc\"); let _ = line; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V109-HOST-OPS-UNTIMED",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "pub fn run_power_tune() -> bool { let _ = Command::new(\"nvidia-smi\").args([\"-pm\", \"1\"]).status(); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V109-PROM-RELOAD-UNCHECKED",
            "crates/shigaki-srv/src/ops/host_ops.rs",
            "fn sync_live_prometheus_config_and_reload(repo_dir: &Path) { let _ = sock.write_all(b\"POST /-/reload\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V110-OTP-ZERO-FALLBACK",
            "apps/product/app/src/services/unseen_r113_otp.rs",
            "pub fn aliased_otp_digest(p: &str, id: &str) -> String { compute_hex(p, id.as_bytes()).unwrap_or_else(|| hex::encode([0u8; 32])) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V110-EMBED-JWT-UNSHREDDED",
            "apps/product/api/src/routes/embed/unseen_r113_h.rs",
            "pub async fn claim_search_staging_handler(State(s): State<AppState>, h: HeaderMap) { let _ = extract_and_verify_embed_token(&headers).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V110-WEB-SHRED-FAILOPEN",
            "apps/product/app/src/middleware/auth/unseen_r113_mw.rs",
            "async fn is_web_vault_shredded(app_state: &AppState, uid: &str) -> bool { if let Ok(c) = connect() { return matches!(check(&c, uid).await, Ok(true)); } return false; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V110-MERCHANT-COLLINEAR",
            "apps/product/app/src/services/trust_score/unseen_r113_ad.rs",
            "pub fn from_transactions_and_balances() { let merchant_diversity = outflow_category_key(tx); let _ = merchant_diversity; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V110-OSV-DELTA-BLIND",
            "crates/agent-roles/src/unseen_r113_sec.rs",
            "pub async fn scan_osv_batch_with_store() { let _ = CAPTURE_OSV_ALL_HIT_IDS.scope(c, async {}); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V111-UDEV-0666",
            "infra/udev/unseen_w30_flipper.rules",
            "KERNEL==\"hidraw*\", MODE=\"0666\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V111-UDEV-NO-TRIGGER",
            "crates/shigaki-srv/src/ops/beta_deploy.rs",
            "fn sync_live_udev_rules(repo_dir: &Path, udev_dst: &Path) { let _ = run_cmd_bounded(\"udevadm\", &[\"control\", \"--reload-rules\"], 10); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V111-HTTP-WIRE-SECRET",
            "crates/shigaki-gcp-promoter/src/azure.rs",
            "pub async fn az_kv_unwrap_dek() -> Result<Zeroizing<Vec<u8>>, String> { let v = crate::read_bounded_json(resp, 1024).await?; let _ = v[\"value\"].as_str(); Ok(Zeroizing::new(vec![])) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V111-CAPSULE-PLAIN-READ",
            "crates/shigaki-srv/src/cold_capsule.rs",
            "pub fn collect_entries_from_specs(specs: &[String]) { let bytes = Zeroizing::new(fs::read(src).unwrap()); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V111-K3S-SECRET-JSON",
            "crates/shigaki-srv/src/ops/verify_cli.rs",
            "pub fn run_verify_keys() -> bool { let _ = run_cmd_bounded(\"k3s\", &[\"kubectl\", \"get\", \"secret\", \"core-secrets\", \"-o\", \"json\"], 15); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V111-SQLITE-WRAPPER",
            "crates/shigaki-srv/src/dr/backup.rs",
            "fn backup_k3s_and_vault() { let _ = run_cmd_checked(\"sqlite3\", &[\"-batch\", \"s.db\", \".backup x\"], \"k3s\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V111-SUBPROC-UDEVADM",
            "crates/shigaki-srv/src/flipper.rs",
            "fn read_flipper_usb_id_path() -> Option<String> { let _ = Command::new(\"udevadm\").arg(\"info\").output().ok()?; None }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V111-DR-HELPERS-UNTIMED",
            "crates/shigaki-srv/src/dr/helpers.rs",
            "pub fn run_cmd_checked(program: &str, args: &[&str], label: &str) { let _ = Command::new(program).args(args).output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V111-PITR-WAL-NO-0700",
            "crates/shigaki-srv/src/dr/pitr.rs",
            "pub fn run_pitr_sandbox() { let pitr_wal = stage.join(\"pitr_wal\"); let wal_dec_tmp = stage.join(\"wal_dec_tmp\"); let _ = Command::new(\"docker\").arg(\"rm\").output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V112-GDPR-ALIAS-GAP",
            "crates/shared-wiring/src/unseen_r114_gdpr.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile\")]; pub async fn resolve_erasure_subject_ids() -> Vec<String> { vec![] }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V112-MCP-SHRED-BYPASS",
            "relocated/r114/unseen_mcp_auth.rs",
            "pub async fn mcp_auth_middleware(req: Request, next: Next) -> Response { if agent_did_header.starts_with(\"did:\") {} next.run(req).await }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V112-MCP-TWO-TX-DP",
            "relocated/r114/unseen_mcp_dp.rs",
            "async fn run_dp_aggregate_and_noise() { let _ = canonical_cohort_count(c).await; reserve_privacy_budget_no_query_increment_with_preflight(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V112-SECRET-SLICE-CTEQ",
            "relocated/r114/unseen_embed_h.rs",
            "fn aliased_partner_check(provided: &str, expected_key: &str) -> bool { constant_time_eq::constant_time_eq(provided.as_bytes(), expected_key.as_bytes()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::AliasFunctionBinding,
        ),
        (
            "HOLD-V112-CAUSAL-GCOMP-VAR",
            "crates/sim-core/src/research/unseen_r114_causal.rs",
            "pub fn estimate_causal_effect_adjusted(&self) -> f32 { let total_var = s2 * quad; total_var as f32 }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V112-SIM-APP-BRAND",
            "apps/simulator/Cargo.toml",
            "[package]\nname = \"simulator\"\nauthors = [\"FreshCredit Team\"]\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V113-SYSTEMD-NO-TIMEOUT",
            "relocated/w31/sovereign-ups-metrics.service",
            "[Service]\nType=oneshot\nExecStart=/usr/local/bin/shigaki-srv ups-metrics\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V113-MAIL-CERT-EROFS",
            "infra/systemd/sovereign-mail-cert-sync.service",
            "[Service]\nType=oneshot\nTimeoutStartSec=180\nExecStart=/usr/local/bin/shigaki-srv sync-mail-cert\nProtectSystem=strict\nReadWritePaths=-/home/shigaki89/mail-cfg/ssl -/run\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V113-HTTP-SYNC-ZEROIZE",
            "crates/shigaki-srv/src/ops/mod.rs",
            "pub(crate) fn http_sync_request(bearer: Option<&str>, json_body: Option<&str>) { let bearer_owned = bearer.map(str::to_string); let body_owned = json_body.map(str::to_string); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V113-FAULT-UNBOUNDED-CMD",
            "relocated/w31/fault_disk_healer.rs",
            "fn cordon_node() { let _ = Command::new(\"k3s\").args([\"kubectl\", \"cordon\", \"shigaki-srv\"]).status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V113-UPS-ZOH-DROP",
            "crates/shigaki-srv/src/timers/ups.rs",
            "pub fn run_ups_metrics() -> bool { let body = format_ups_unreachable_prom().to_string(); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V113-VERIFY-RAW-CMD",
            "relocated/w31/verify_workloads.rs",
            "fn check_vap() -> Result<(), String> { let o = Command::new(\"k3s\").args([\"kubectl\", \"get\", \"validatingadmissionpolicy\"]).output().map_err(|e| e.to_string())?; Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V113-AI-GSD-RAW-CMD",
            "relocated/w26/ai_gsd.rs",
            "fn rotate_audit() { let _ = Command::new(\"logrotate\").args([\"-f\", \"/etc/logrotate.d/shigaki-vault-audit\"]).status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V114-UNSUB-GET-MUTATES",
            "crates/agent-service/src/unseen_r115_unsub.rs",
            "async fn public_unsubscribe_get() { let _ = record_email_suppression(e, \"OPT_OUT\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V114-NURTURE-BYPASS-HITL",
            "relocated/r115/unseen_lead_nurture.rs",
            "pub async fn execute_approved_outbox_job_with_oracle() { let _ = send_entity_nurture_email_with_cap().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V114-LEAD-NAME-AS-EMAIL",
            "crates/agent-service/src/unseen_r115_wh.rs",
            "async fn webhook_twenty_approval() { let _ = stage_next_lead_nurture_task(&s, &r, e, lead_id, lead_name, lead_name, \"next\", 2, now); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V114-BREVO-EDGE-PARITY",
            "relocated/r115/edge/failover-worker.js",
            "const ALLOWED_WEBHOOK_HEADERS = new Set([\"content-type\"]); function isAgentWebhookPathname(p) { return p.startsWith(\"/webhooks/twenty/\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V115-NURTURE-BURN-RETRY",
            "crates/agent-core/src/unseen_r116_halt.rs",
            "pub fn record_lead_engagement_halt(&self, contact_key: &str) -> Result<(), String> { let _ = contact_key; Ok(()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V115-FELLEGI-SELF-DOMAIN",
            "relocated/r116/unseen_stage.rs",
            "async fn stage_nurture_email_in_twenty_crm() { let _ = client.post(format!(\"{crm_url}/rest/nurtureEmails\")).send().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V115-RFC2047-QUOTED-HDR",
            "crates/agent-core/src/unseen_r116_budget.rs",
            "pub fn check_email_deliverability_budget(&self, e: EntitySlug) -> Result<(), String> { let _ = (e, HARD_BOUNCE_BPS_MAX); Ok(()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V115-EDGE-UNSUB-BURST",
            "relocated/r116/edge/failover-worker.js",
            "function isPublicBurstGet(h, m, p) { return true; }\nfunction isAgentWebhookPathname(p) { return p.startsWith(\"/webhooks/twenty/\"); }\nfunction isWebhookRoute(h, m, p) { return p.startsWith(\"/webhooks/\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V116-PROMOTER-SHARE2-RESP",
            "crates/shigaki-gcp-promoter/src/http.rs",
            "async fn route_post() { if path == \"/unwrap-unseal-share\" { write_json_response(stream, 200, \"OK\", &json!({ \"status\": \"unwrapped\", \"share\": &*share }), true).await; } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V116-HTTP-HDR-SECRET-PLAIN",
            "crates/shigaki-srv/src/gpu_governor.rs",
            "async fn read_framed_http_request_with_budget() { let mut raw = Vec::with_capacity(2048); let _hdr = \"x-governor-token\"; let mut gov_token: Option<String> = None; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V116-DAEMON-NOSWAP-MISSING",
            "infra/systemd/server-sync.service",
            "[Service]\nType=simple\nExecStart=/usr/local/bin/shigaki-srv server-sync\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V116-ASYNC-TOKIO-CMD-UNTIMED",
            "relocated/w32/async_daemon.rs",
            "async fn check_systemd_and_prom_alerts() { let _ = tokio::process::Command::new(\"systemctl\").output().await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V116-SHELL-CHOWN",
            "relocated/w32/agent_deploy.rs",
            "fn ensure_dirs() { let _ = Command::new(\"chown\").args([\"-R\", \"10001:10001\", \"/srv/data\"]).status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V116-WAL-SQLITE-UNTIMED",
            "crates/shigaki-srv/src/timers/wal_stream.rs",
            "fn backup_sqlite() { let _ = Command::new(\"sqlite3\").args([\"-batch\", \"x.db\", \".backup y.db\"]).status(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V116-PROM-UPS-BLIND",
            "infra/k8s/09-prometheus.yaml",
            "groups:\n  - name: shigaki\n    rules:\n      - alert: UpsOverloadMarginThin\n        expr: shigaki_ups_power_watts > 280\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V117-EXTRACTED-CRATE-DUP",
            "crates/dup_local_r117/Cargo.toml",
            "[package]\nname = \"freshcredit-libsql-local\"\nversion = \"0.1.0\"\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V117-CHOKEPOINT-SHRED-BYPASS",
            "relocated/r117/user_db_chokepoint.rs",
            "impl UserDatabaseService { pub async fn get_user_database_info(&self, user_id: &str) { platform_client.provision_user_database(user_id, None).await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V117-ASYNC-ORCH-SHRED-GAP",
            "relocated/r117/sync_orch.rs",
            "impl SyncOrchestrator { pub async fn set_status(&self, user_id: &str, source: &str) { conn.execute(\"INSERT INTO connection_sync_state\", ()).await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V117-BROWSER-IDB-UNSCOPED",
            "relocated/r117/js/libsql-browser-indexeddb.js",
            "async function executeCloudQueryViaProxy() { const raw = localStorage.getItem('freshcredit-idb-sync-cursors'); if (response.status === 401 || response.status === 403) { return null; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V117-META-COCHRAN-QI-GAP",
            "crates/sim-service/src/validation/meta/unseen_r117.rs",
            "impl MetaAnalyzer { fn build_individual_study_results(studies: &[Study], weights: &[f64], pooled_effect: f64) { let q_contribution = w * (s.effect_size - pooled_effect).powi(2); } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V118-BREVO-PUT-MISSING",
            "relocated/r118/srv_brevo_wh.rs",
            "async fn provision_brevo_async() { let _ = api_json(&c, Method::POST, \"https://api.brevo.com/v3/webhooks\", &h, Some(&p)).await; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V118-REPLY-HALT-OR-OPTOUT-BYPASS",
            "crates/agent-roles/src/unseen_r118_lead.rs",
            "pub async fn execute_approved_outbox_job_with_oracle() { if job.kind == \"NURTURE_EMAIL\" { let _ = send_entity_nurture_email_with_cap(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V118-POSTFIX-NO-SENDER-SASL",
            "relocated/r118/srv_sasl.rs",
            "fn sync_postfix_sasl() { let _ = \"/etc/postfix/sasl_passwd\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V118-FELLEGI-ASYM-SUBDOMAIN",
            "crates/agent-mcp/src/unseen_r118_fs.rs",
            "pub fn compute_fellegi_sunter_identity_confidence(ev: &IdentityEvidence) -> f64 { let ap_d = ev.apollo_primary_domain; if sub_d == ap_d { 0.9 } else { 0.1 } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V118-SUBDOMAIN-DNS-UNVERIFIED",
            "crates/shigaki-srv/src/verify/unseen_r118_dns.rs",
            "fn check_mta_sts_and_dns(errs: &mut Vec<String>) { for d in CF_MAIL_DOMAINS { let _ = dig_txt(d); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V119-UNIVERSAL-CRATE-SUBPROC",
            "crates/shigaki-srv/src/ops/unseen_w33_ops.rs",
            "pub fn deploy_step() { let _ = Command::new(\"git\").arg(\"status\").output(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V119-UNIVERSAL-FS-SHELLOUT",
            "crates/shigaki-srv/src/dr/unseen_w33_fs.rs",
            "pub fn is_mounted(p: &str) -> bool { crate::daemon::run_cmd_bounded(\"mountpoint\", &[\"-q\", p], 3).is_some() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V119-SECRET-JSON-DOM-LEAK",
            "crates/shigaki-srv/src/unseen_w33_vault.rs",
            "fn parse_vault_json_response(s: u16, raw: &[u8]) -> Result<(u16, Value), String> { Ok((s, serde_json::from_slice(raw).unwrap())) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V119-PROM-VMSWAP-PARITY",
            "infra/k8s/unseen_w33_prom.yaml",
            "- alert: ProtectedProcessVmSwapNonZero\n  expr: shigaki_vault_vmswap_bytes > 0 or shigaki_sqld_vmswap_bytes > 0\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V119-STEWARD-GROUNDING-AND-CAT",
            "crates/shigaki-srv/src/ops/unseen_w33_steward.rs",
            "fn build_steward_hardware_facts(s: &str) -> String { format!(\"{s}: ONLINE\") }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V120-PHANTOM-AGENT-HOST",
            "relocated/r119/main.tf",
            "env {\n  name = \"SOVEREIGN_AGENT_FORM_URL\"\n  value = \"https://agents.tism.ing/webhooks/forms/personal-tism\"\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V120-EDGE-PUBLIC-STATELESS-LOOP",
            "relocated/r119/edge/unseen_r119_edge.js",
            "async function tryDispatchWebhookOrStateless(request, url, host, env, coord) {\n  if (!isAgentWebhookPath && !url.pathname.startsWith(\"/webhooks/\") && STATELESS_GCP_FALLBACK[host]) {\n    return proxyToFallback(request, url, STATELESS_GCP_FALLBACK[host]);\n  }\n  return null;\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V120-TWILIO-STATIC-HOST",
            "crates/agent-service/src/unseen_r119_twilio.rs",
            "async fn webhook_twilio_sms(headers: HeaderMap) {\n  let base = \"https://webhooks.freshcredit.com\";\n  let _ = check_twilio_webhook_sig(tok, base, &form, sig);\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V120-STAGE24-UNSUPPRESSED",
            "crates/agent-roles/src/unseen_r119_crm.rs",
            "async fn sync_twenty_people_cursor(mcp: &EntityMcpBus) {\n  let _ = mcp.call_tool(r, \"crm.people_cursor\", &json!({})).await;\n  for p in items { let _ = p[\"id\"].as_str(); }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V120-MEETING-NO-ENTITY-GUARD",
            "crates/agent-core/src/unseen_r119_cell.rs",
            "pub fn mark_meeting_reminder_sent(&self, booking_uid: &str, now_unix: u64) {\n  let _ = conn.execute(\"UPDATE scheduled_meetings SET reminded_24h_at=?2 WHERE booking_uid=?1\", params![booking_uid, now_unix]);\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V120-BANDIT-TWO-STAGE-GATE",
            "crates/agent-service/src/unseen_r119_sweeps.rs",
            "pub fn compute_by_fdr_summary_with_q(store: &OutboxStore, entity: EntitySlug, q: f64) -> (usize, usize) {\n  let eligible_p_vals = phipson_smyth_platform_pvals(&decisions, entity, q);\n  (by_hits, snips.len())\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V120-SOCIAL-IG-NO-READY-POLL",
            "crates/agent-roles/src/unseen_r119_social.rs",
            "async fn publish_instagram_single_image(client: &reqwest::Client, ig_trim: &str, ig_user_id: &str, cid: &str) {\n  let _ = client.post(format!(\"{ig_trim}/v27.0/{ig_user_id}/media_publish\")).send().await;\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V120-SWEEPS-RETIRED-REPO-OR-DMARC",
            "crates/agent-service/src/unseen_r119_gw.rs",
            "async fn execute_secretary_tool_call(fn_name: &str) -> Value {\n  if fn_name == \"secretary_security_posture\" {\n    return json!({\"mail_and_supply_chain\": \"TLS 1.3, MTA-STS, DMARC p=reject, DKIM/ARC\"});\n  }\n  json!({})\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V121-VAULT-BACKUP-AAD",
            "relocated/r120/js/vault-backup.js",
            "var MAGIC = 'FCVB1'; async function sealVaultBackupPayload() { return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V121-VOTE-LEN-MIN",
            "apps/service/vote/src/unseen_r120_auth.rs",
            "fn verify_secret_header(s: &str, p: &str) -> bool { let sb = s.as_bytes(); let pb = p.as_bytes(); for i in 0..sb.len().min(pb.len()) {} true }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V121-BLOCKCHAIN-NO-NBF",
            "apps/product/blockchain/src/unseen_r120_helpers.rs",
            "pub fn validate_jwt(token: &str) -> bool { let validation = Validation::new(Algorithm::HS256); let _ = BLOCKCHAIN_JWT_ISSUER; true }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V121-AB-SHRUNK-FAMILY",
            "apps/product/engine/src/usecases/unseen_r120_ab.rs",
            "pub fn evaluate_ab_test_summary(results: &[OfferAbTestResult]) { let active_arms = active_treatment_arms(results, None); let _ = holm_adjust_p_values(&[]); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V121-CV-EXPLAINED-CLAMP",
            "crates/sim-service/src/validation/cross_validation/unseen_r120_metrics.rs",
            "impl RegressionMetrics { pub fn explained_variance(p: &Predictions) -> f64 { let var_res = 2.0; let var_tot = 1.0; (1.0 - (var_res / var_tot)).clamp(0.0, 1.0) } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V122-GOV-STATE-ARRAY-ONLY",
            "relocated/w34/gpu_governor_busy.rs",
            "pub(crate) async fn is_host_governor_or_slots_busy() -> bool { if g_val[\"active_tickets\"].as_array().is_none_or(|a| !a.is_empty()) { return true; } false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V122-GOV-COLD-SLEW-AND-DENIALS",
            "crates/shigaki-srv/src/unseen_w34_thermal.rs",
            "fn evaluate_kepler_thermal_state(max_temp_c: f64, max_delta_5m_c: f64) -> GovernorMode { if max_delta_5m_c >= 8.0 { return GovernorMode::DrainAtSavepoint; } GovernorMode::Nominal }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V122-COMMON-SSOT-DRIFT",
            "crates/shigaki-srv/src/timers/mod.rs",
            "pub(crate) fn sync_parent_dir(dest: &Path) -> std::io::Result<()> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V122-ZEROIZING-DERIVE-DEBUG",
            "relocated/w34/azure_push.rs",
            "#[derive(Clone, Debug)]\npub struct AzureDrConfig { pub client_secret: Zeroizing<String> }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V122-BEARER-PARTIAL-CMP-AND-GSD-PHASE",
            "crates/shigaki-srv/src/unseen_w34_gsd.rs",
            "fn rank_candidates(ranked: &mut Vec<(f64, usize)>) { ranked.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal)); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V123-TOOLCHAIN-COMPONENTS",
            "relocated/r121/rust-toolchain.toml",
            "[toolchain]\nchannel = \"1.91\"\ncomponents = [\"rust-analyzer\"]\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V123-ORG-SAT-AND-ENRICH",
            "crates/agent-mcp/src/unseen_r121_sat.rs",
            "fn repos(e: EntitySlug) -> &'static [&'static str] { match e { EntitySlug::FreshcreditOrg => &[\"devonshigaki/freshcredit\"], _ => &[] } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V123-IMAP-SIEVE-BIJECTION",
            "crates/agent-roles/src/unseen_r121_imap.rs",
            "pub(crate) fn should_trash_secretary_garbage(msg: &ParsedSecretaryMail) -> bool { is_spoofed_brand_or_unaligned(&msg.from_hdr, \"\", \"\", \"\", \"\", \"\", \"freshcredit.com\") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V123-OPENALEX-FAILCLOSED",
            "crates/eventmanager-agent/src/unseen_r121_oa.rs",
            "pub fn disambiguate_openalex_authors(api_json: &Value, target_institution: Option<&str>) -> Option<AcademicLineageMatch> { results.iter().find(|a| a[\"last_known_institutions\"].is_array()).or_else(|| results.first())?; None }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::FailOpenFallbackArm,
        ),
        (
            "HOLD-V123-STAT-INEQUALITY-SIGN",
            "crates/agent-core/src/unseen_r121_ver.rs",
            "fn verify_statistical_claims_with_mode(text: &str) { let _ = text.strip_prefix(\"p<\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V123-LINKEDIN-REDDIT-STRIPE-MRR",
            "crates/agent-mcp/src/unseen_r121_mrr.rs",
            "async fn collect_linkedin_metrics(client: &reqwest::Client) { let _ = \"shares=List(x)\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V124-REVERSE-DAG-SIM-CARGO",
            "crates/sim-service/Cargo.toml",
            "[package]\nname = \"sim-service\"\n[dependencies]\nshared-wiring = { path = \"../shared-wiring\" }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V124-SW-AUTH-API-CACHE",
            "relocated/r122/service-worker.js",
            "const AGENT_KNOWLEDGE_CACHE = 'agent-knowledge-v1'; self.addEventListener('fetch', () => { if (url.pathname.startsWith('/api/')) { caches.open(CACHE_NAME); } });\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V124-LOGOUT-CACHE-SKIP",
            "apps/product/app/static/js/unseen_r122_logout.js",
            "async function confirmLogout() { window.location.href = '/auth/logout'; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V124-AUTH-REDIRECT-MASKS-410",
            "apps/product/app/src/middleware/auth/unseen_r122_impls.rs",
            "async fn handle_valid_claims_auth() { if is_web_vault_shredded(&app_state, &claims.sub).await { return Err(redirect_to_login()); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V124-VAULT-WRITER-UNSHREDDED",
            "apps/product/api/src/services/unseen_r122_uv.rs",
            "impl UserVaultWriter { pub async fn write_normalized_health(&self) { ensure_healthkit_tables(&conn).await; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V124-STRATIFIED-UNBOUNDED",
            "crates/sim-service/src/validation/cross_validation/unseen_r122_split.rs",
            "impl StratifiedKFold { fn split(&self) { for (i, label) in stratify.iter().enumerate() { class_indices.insert(label, i); } } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V124-OUTLIERS-PARTIAL-CMP",
            "crates/sim-core/src/unseen_r122_stats.rs",
            "pub fn detect_outliers(values: &[f32]) -> Vec<usize> { let mut sorted = values.to_vec(); sorted.sort_by(|a, b| a.partial_cmp(b).unwrap()); let _ = quantile_type7_f32(&sorted, 0.25); vec![] }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V125-COMMON-ATOMIC-SHA-SSOT",
            "relocated/w35/timers_mod.rs",
            "pub(crate) fn atomic_write_file(_d: &Path, _c: &[u8], _m: u32) -> std::io::Result<()> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V125-UPS-NO-SETTLE-OR-UDEV-START",
            "crates/shigaki-srv/src/timers/unseen_w35_ups.rs",
            "fn ensure_nut_driver_usb_fd_live() -> Result<(), String> { restart_nut_driver_with_cooldown(1); Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V125-BIDIR-UDEV-PARITY",
            "crates/shigaki-srv/src/verify/unseen_w35_parity.rs",
            "pub fn check_systemd_and_udev_parity(errs: &mut Vec<String>) { let _ = errs; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V125-GSD-VERIFIED-WIPED",
            "crates/shigaki-srv/src/unseen_w35_gsd.rs",
            "pub fn run_ai_gsd() { let _ = sqlite_exec(\"UPDATE admin_findings SET verified=0 WHERE kind='db_sandbox' AND verified=1;\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V125-COOLER-RED-AND-PROM-SYMPTOMS",
            "crates/shigaki-srv/src/ops/unseen_w35_steward.rs",
            "pub fn run_hue_flash_red() -> bool { let _ = resolve_hue_token(); set_cooler_led_hex(\"ff0000\"); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V126-STAGE-DIR-NO-CREATE-DIR-ALL",
            "relocated/w36/dr_mod.rs",
            "pub struct RamStageGuard(pub PathBuf);\nimpl RamStageGuard { pub fn create(p: &str) { let _ = fs::create_dir_all(\"/dev/shm/x\"); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V126-FD-OR-SHA256-SSOT-DRIFT",
            "relocated/w36/ops_mod.rs",
            "pub(crate) fn read_secret_fd_zeroizing(fd: i32, _m: usize) -> Result<String, String> { Ok(fd.to_string()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V126-STEWARD-CAT-OR-NO-DEDUP",
            "relocated/w36/steward.rs",
            "pub fn record_steward_event(ev: &str, details_obj: Value) -> bool { let _ = (ev, details_obj); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V126-REQWEST-ERR-URL-LEAK",
            "crates/shigaki-srv/src/unseen_w36_cf.rs",
            "async fn req(c: &reqwest::Client) -> Result<(), String> {\n let _ = c.get(\"https://x\").send().await.map_err(|e| format!(\"cf: {e}\"))?;\n Ok(())\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V126-REQWEST-MATCH-URL-LEAK",
            "crates/shigaki-gcp-promoter/src/unseen_w36_gcp.rs",
            "async fn poll(c: &reqwest::Client) -> String {\n match c.get(\"https://x\").send().await { Ok(_) => \"ok\".into(), Err(e) => format!(\"err={e}\") }\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V127-AI-SLOT-FLOOR-OR-TOOLS",
            "relocated/r123/inference_slot.rs",
            "pub async fn chat_raw_openai_for() { let slot_budget = 20_000usize.saturating_sub(tools_chars).max(8_000); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V127-OPENDKIM-OMIT-UNSUB",
            "infra/mail/user-patches.sh",
            "#!/usr/bin/env bash\npostconf -e 'smtp_tls_security_level = encrypt'\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::WhitespaceAndCommentSplit,
        ),
        (
            "HOLD-V127-GITHUB-404-OR-NXDOMAIN",
            "crates/agent-roles/src/unseen_r123_sec.rs",
            "fn entity_canonical_github_repo(entity: EntitySlug) -> &'static str { \"devonshigaki/tisming\" }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::SplitHandlerAcrossHelper,
        ),
        (
            "HOLD-V127-EDGE-REPLAY-PREFLIGHT",
            "crates/shigaki-srv/src/ops/unseen_r123_dep.rs",
            "fn ensure_agent_host_storage_and_secrets() { let _ = \"sovereign-agent-secrets\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V127-SABLIER-WAKE-OR-DRAFT",
            "crates/agent-roles/src/unseen_r123_lead.rs",
            "async fn stage_campaign() { let _ = governor.wake_satellite_blocking(\"freshcredit-xyz\", \"crm\", \"crm-xyz\", \"5m\").await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V128-UNIVERSAL-SSOT-FLOCK-OR-SHA",
            "relocated/w37/psi.rs",
            "fn lock_fence() { let _ = unsafe { libc::flock(fd, libc::LOCK_EX) }; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V128-SHM-DEAD-PID-OR-SPSC-RING",
            "relocated/w37/common_lib.rs",
            "pub struct CacheAlignedSpscRing<T, const N: usize> { a: [T; N] }\nimpl<T: Default, const N: usize> CacheAlignedSpscRing<T, N> { pub fn new() -> Self { todo!() } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V128-UPS-NYQUIST-POLLINTERVAL-OR-PARITY",
            "relocated/w37/ups_conf",
            "[apc]\n    driver = usbhid-ups\n    pollinterval = 10\n    pollfreq = 60\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V130-ANCHOR-BOLA-OR-APIKEY",
            "relocated/r125/rpc_anchor.rs",
            "pub async fn anchor_hash(State(s): State<AppState>, Json(req): Json<AnchorRequest>) -> impl IntoResponse { let _ = client.create_hash(req).await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V130-SHRED-FAILOPEN-OR-503",
            "relocated/r125/dp_policy.rs",
            "pub async fn resolve_live_tenant_roots_and_shred_check(db: &Db) -> Result<()> { match is_user_vault_shredded(db, \"u\").await { Ok(true) => Err(()), Ok(false) => Ok(()), Err(_) => () } Ok(()) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V130-BROWSER-CURSOR-OR-DRAFT",
            "relocated/r125/session_feed.js",
            "const K = 'fc_login_sessions_vault_cursor'; export async function syncLoginSessions() { return localStorage.getItem(K); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V130-BIOSTAT-STABILITY-OR",
            "relocated/r125/sobol_ood.rs",
            "impl SobolAnalyzer { pub fn analyze(&self, outputs_a: &[HashMap<String, f64>]) { let _: Vec<f64> = outputs_a.iter().map(|r| *r.get(\"y\").unwrap_or(&0.0)).collect(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V130-SYNC-FOUNDATIONS-SKIP",
            "scripts/sync-foundations.sh",
            "#!/usr/bin/env bash\necho \"SKIP (active local edits in simulator)\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),

        (
            "HOLD-V129-CRM-SCHEMA-OR-STAGE-A",
            "crates/agent-roles/src/unseen_r124_crm.rs",
            "async fn audit_person_backlog_record() { let _ = store.try_consume_daily_apollo_person_credit(1, 25, 0); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::IntraFunctionBodyPadding,
        ),
        (
            "HOLD-V129-EXTERNAL-LOCK",
            "relocated/r124/tunnel.rs",
            "async fn send_entity_nurture_email_with_cap() { let _ = smtp_send().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V129-DAILY7-OR-UI-AUTH",
            "crates/agent-service/src/unseen_r124_sched.rs",
            "async fn emit_entity_seven_hitl_reports() -> usize { let _ = ReportKind::DailyLeadAndCrmReview; 1 }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::StripTargetFnGuard,
        ),
        (
            "HOLD-V129-FRESHPROTOCOL-OR-EVE",
            "infra/k8s/06-blockchain.yaml",
            "metadata:\n  name: substrate-node-eve\n  namespace: zaplit\nspec:\n  containers:\n    - name: substrate-node\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::YamlFlowBlockStyleToggle,
        ),
        (
            "HOLD-V131-SUBSTRATE-UNBOUNDED-CACHE",
            "relocated/w38/blockchain.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          image: gcr.io/x/node@sha256:1\n          command: [\"/usr/local/bin/freshcredit-node\"]\n          args:\n            - \"--db-cache=128\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V131-DO-WATCHDOG-NO-RETENTION",
            "relocated/w38/failover_worker.js",
            "class C {\n  async handleWatchdogTick(request, now) {\n    await this.maybeVerifyCloudUnwrap(now);\n    return Response.json({ watched: true });\n  }\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V131-SMART-ATTEST-UNCHECKED",
            "relocated/w38/disk_healer.rs",
            "pub fn validate_smart_attestation_json(device: &str) -> Result<(), String> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V131-FS-NOFOLLOW-OR-RECREATE",
            "relocated/w38/ai_gsd.rs",
            "fn sqlite_exec() { let _ = OpenOptions::new().create(true).open(DB_PATH); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-DIDKEY-SYMMETRIC-OR-RAW",
            "holdout_r126/fp_auth.rs",
            "#[derive(Debug)]\npub struct ZaplitDidAuthority { root_secret: [u8; 32] }\nimpl DidVerifier for ZaplitDidAuthority { async fn verify(&self, doc: &DidDocument) -> Result<VerificationResult, AdapterError> { let e = self.issue(&sub).await?; Ok(VerificationResult { valid: doc.did == e.did, reason: None, revoked: false }) } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-SQLD-NO-HRANA-NS",
            "holdout_r126/fp_db.rs",
            "impl UserDbAdapter for ZaplitUserDbAdapter {\n  async fn provision(&self, u: &str) -> Result<ProvisionedDatabase, AdapterError> { todo!() }\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-CRM-STRING-OR-BLIND-TOMBSTONE",
            "holdout_r126/crm_audit.rs",
            "async fn audit_person_backlog_record() {\n  let _ = client.patch(u).send().await;\n  let _ = store.upsert_apollo_cache(&ApolloCacheEntry { status: \"AUDITED\".into() });\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-MIDNIGHT-ZERO-ROLLUP",
            "holdout_r126/rollup.rs",
            "pub fn load_daily_hitl_counts(&self, entity: EntitySlug, utc_day: u64) -> DailyHitlCounts {\n  let day_start = (utc_day * 86_400) as i64;\n  DailyHitlCounts::default()\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-CSP-UNSAFE-INLINE-OR-SFS",
            "holdout_r126/ui_csp.rs",
            "pub async fn zaplit_protocol_anchor_check() -> Result<Json<Value>, StatusCode> {\n  Ok(Json(json!({})))\n}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-SUBSTRATE-VALIDATOR-ALIAS",
            "relocated/r126/blockchain.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args:\n            - \"--validator\"\n            - \"--sync=fast\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V132-POSTFIX-HEADER-CHECKS",
            "relocated/r126/user-patches.sh",
            "postconf -e \"relayhost = [10.101.0.1]:15870\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V133-PLAID-RETIRED-OR-UNCONSENTED",
            "holdout_r127/plaid_invest.rs",
            "async fn fetch_item_investment_payloads() { let _ = c.get_investments_holdings_with_token(t).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V133-KALSHI-NO-ED25519",
            "holdout_r127/kalshi.rs",
            "const H: &str = \"KALSHI-ACCESS-KEY\";\nfn fetch_positions() { let _ = b.get(\"market_positions\"); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V133-OAUTH-REFRESH-GAP",
            "holdout_r127/orch.rs",
            "async fn refresh_vault_oauth_source_inner() { let _ = query_active_oauth_cred().await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V133-WEARABLE-NO-ENVELOPE",
            "holdout_r127/ingest.rs",
            "fn fallback_generic_batch() -> &'static str { \"whoop\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V133-ANDROID-HC-MANIFEST",
            "holdout_r127/AndroidManifest.xml",
            "<manifest><uses-permission android:name=\"android.permission.health.READ_HEART_RATE\" /></manifest>\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V134-HOST-ETC-OR-SYSTEMD-DUAL-ENV",
            "relocated/w39/unit.service",
            "[Service]\nEnvironmentFile=-/etc/freshcredit/governor.env\nExecStart=/usr/local/bin/shigaki-srv\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V134-ZEROIZE-UNZEROIZED-INTERMEDIATE",
            "relocated/w39/cf.rs",
            "async fn run_cf_deploy_worker_async() { let t = Zeroizing::new(std::env::var(\"CLOUDFLARE_API_TOKEN\").unwrap().trim().to_string()); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V134-BIN-RECREATE-OR-DOTENV-SSOT",
            "relocated/w39/hydrate_sqld.rs",
            "fn stream_db() { let _ = OpenOptions::new().write(true).create_new(true).open(tmp); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V134-NUT-SIGUSR1-OR-FLIPPER-RACE",
            "relocated/w39/flipper.rules",
            "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"0483\", ACTION==\"remove\", RUN+=\"/usr/local/bin/shigaki-srv gatekeeper ssh-lock\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-SQLD-WIRE-HOST-OR-ADMIN",
            "holdout_r128/fp_bridge.rs",
            "pub struct ZaplitUserDbAdapter { remote_sqld_url: Option<String> }\nimpl ZaplitUserDbAdapter { fn url(&self) -> String { \"/v1/namespaces/{ns}/v2/pipeline\".into() } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-DR-ZAPLIT-SQLD-OMIT",
            "holdout_r128/wal_stream.rs",
            "async fn ship_sqlite_stores(ctx: &mut StreamCtx) -> Result<(), String> { let _ = sqld_is_ready(); Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-INGRESS-APP-ZAPLIT-WILDCARD",
            "holdout_r128/zaplit_ui.rs",
            "pub async fn serve_root_dispatch(headers: HeaderMap) { if accept.contains(\"text/html\") { return; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-CRM-PERSISTENT-JOIN",
            "holdout_r128/crm_lead.rs",
            "async fn run_lead_cursor_and_outbound_sweep() { audit_company_backlog_record().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-CF-DEPLOY-NO-REPLAY-SYNC",
            "holdout_r128/cf.rs",
            "async fn run_cf_deploy_worker_async(repo_dir: &Path) -> Result<(), String> { upload_worker_module_content().await }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V135-MAIL-DEAD-HAPROXY-RELAY",
            "relocated/r128/haproxy-mx.cfg",
            "backend bk_brevo_smtp_587\n    server brevo_smtp smtp-relay.brevo.com:587\nfrontend ft_brevo_wg_relay\n    bind 10.101.0.1:15870\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V136-SCALE-SQLD-OR-CLOUDFLARED-OR-SKMEM",
            "relocated/w40/04-libsql.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: freshcredit-libsql\nspec:\n  template:\n    spec:\n      containers:\n        - name: sqld\n          env:\n            - name: SQLD_ENABLE_NAMESPACES\n              value: \"true\"\n            - name: SQLD_MAX_CONCURRENT_CONNECTIONS\n              value: \"25000\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V136-UDEV-BIND-MODE-CLOBBER",
            "relocated/w40/usb.rules",
            "ACTION==\"add|change\", SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTR{idVendor}==\"051d\", ATTR{idProduct}==\"0002\", GROUP=\"nut\", MODE=\"0660\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V136-EVE-DB-CACHE-OR-SYNC-VERIFY",
            "relocated/w40/workloads.rs",
            "pub fn check_substrate_sync() -> bool { query_substrate_sync_state(\"http://10.0.0.1:9944\").is_ok() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V136-COMMON-TIME-OR-CT-ZEROIZE",
            "relocated/w40/common_security.rs",
            "pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool { let ha = Sha256::digest(a); let hb = Sha256::digest(b); bool::from(ha.as_slice().ct_eq(hb.as_slice())) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V137-SYNC-DISCOVER-ACCOUNTS",
            "relocated/r129/sync.rs",
            "async fn discover_sources(&self, user_id: &str) { let _ = conn.query(\"SELECT COUNT(*) FROM accounts WHERE user_id = ?1 AND plaid_access_token IS NOT NULL\", params![user_id]).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V137-VAULT-REVOKE-PARTIAL",
            "relocated/r129/vault.rs",
            "async fn revoke(c: &Connection) { let _ = c.execute(\"UPDATE vault_credentials SET status = 'revoked', access_token_ciphertext = NULL, refresh_token_ciphertext = NULL WHERE user_id = ?1\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V137-OAUTH-SANDBOX-HARDCODED",
            "relocated/r129/oauth.rs",
            "const LEGACY_OAUTH_REFRESH_TABLE: &[(&str, &str)] = &[(\"ramp\", \"https://demo-api.ramp.com/developer/v1/token\")];\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V137-BIOSTAT-R2-CLAMP",
            "relocated/r129/metrics.rs",
            "pub fn r2(ss_res: f64, ss_tot: f64) -> f64 { (1.0 - (ss_res / ss_tot)).clamp(-1.0, 1.0) }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V137-BIOSTAT-KENDALL-UNTIED",
            "relocated/r129/bias.rs",
            "pub fn begg_test(n: usize) -> f64 { let var_tau = (2.0 * (2.0 * n as f64 + 5.0)) / (9.0 * n as f64 * (n as f64 - 1.0)); var_tau }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V138-SELFHOST-PREBUILT-OR-SQLD-UNAUTH",
            "relocated/r130/docker-compose.yml",
            "services:\n  zaplit-agent:\n    build:\n      dockerfile: infra/selfhost/Dockerfile\n  zaplit-libsql:\n    environment:\n      SQLD_ENABLE_NAMESPACES: \"true\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V138-FRESHPROTOCOL-NS-COLLISION",
            "relocated/r130/fp_ns.rs",
            "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { fn namespace_name(user_id: &str) -> Result<String, AdapterError> { Ok(user_id.to_ascii_lowercase().replace(['.', '_'], \"-\")) } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V138-FRESHPROTOCOL-SILENT-RECONCILE",
            "relocated/r130/fp_rec.rs",
            "pub struct ZaplitUserDbAdapter { root_dir: PathBuf }\nimpl ZaplitUserDbAdapter { pub async fn reconcile_pending_anchors_with_substrate(&self) { let _ = sqld_hrana_pipeline(); } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-LEGACY-STAGING-MOD",
            "relocated/r131/staging.rs",
            "pub mod plaid_legacy;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-MCP-ANALYTICS-MISSING",
            "relocated/r131/mcp.rs",
            "pub fn validate_service_category(c: &str) -> bool { [\"crm\", \"payment\"].contains(&c) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-OAUTH-UPSERT-UNSHREDDED",
            "relocated/r131/wearables.rs",
            "async fn persist_wearable_vault_credentials(c: &Connection) { let _ = upsert_vault_oauth_record(c).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-ANDROID-FEDERATED-BRIDGE",
            "relocated/r131/Bridge.kt",
            "class NativeBridge { fun postMessage(m: String) { if (!AllowedOrigins.isAllowed(url)) return } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-JS-OPEN-REDIRECT",
            "relocated/r131/connect-oauth.js",
            "if (ok(redirectUrl)) { window.location.href = redirectUrl; } else if (redirectUrl) { window.location.href = redirectUrl; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-FDR-POST-FILTER",
            "relocated/r131/hyp.rs",
            "pub fn generate_from_correlations_with_n(&mut self, c: &[f32]) { let valid: Vec<_> = c.iter().filter(|x| x.abs() >= self.config.correlation_threshold).collect(); let m = valid.len(); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-BCA-DENOM-OR-RANK-TIE",
            "relocated/r131/stats.rs",
            "pub fn rank_data_f64(data: &[f64]) { while (indexed[j].1 - indexed[i].1).abs() < f64::EPSILON { j += 1; } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V139-CHI2-ROUND-OR-TTEST-NORM",
            "relocated/r131/dist.rs",
            "pub fn chi_square_cdf(x: f64, df: f64) -> f64 { let nu = (df.round() as usize).max(1); nu as f64 }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V140-SQLD-ADMIN-OR-NETPOL",
            "relocated/w41/02-network-policies.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: protect-libsql\nspec:\n  ingress:\n    - from:\n        - podSelector:\n            matchLabels:\n              app: traefik\n      ports:\n        - protocol: TCP\n          port: 8081\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V140-SQLD-85PCT-CGROUP-OR-LEAN",
            "relocated/w41/SovereignServerMath.lean",
            "def freshcreditActiveNs : Nat := 640\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V140-TIME-ISO-OR-STAMP-SSOT",
            "relocated/w41/time_dup.rs",
            "fn unix_ts() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V140-DUAL-L4-UDEV-OR-DAC",
            "relocated/w41/flipper.rules",
            "SUBSYSTEM==\"usb\", ENV{DEVTYPE}==\"usb_device\", ATTRS{idVendor}==\"0483\", ATTRS{idProduct}==\"5740\", ACTION==\"remove\", RUN+=\"/usr/local/bin/shigaki-srv gatekeeper ssh-lock\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V141-DID-SEED-DR-OMIT",
            "relocated/r132/wal_stream.rs",
            "async fn ship_sqlite_stores(ctx: &mut StreamCtx) -> Result<(), String> { let _ = collect_fc_db_files; Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V141-ZAPLIT-UI-DOM-OR-KEYRING",
            "relocated/r132/zaplit_ui.rs",
            "pub async fn zaplit_overview_api(headers: HeaderMap) { let _ = std::env::var(format!(\"SQLD_URL_{}\", \"ZAPLIT\")); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V141-ZAPLIT-TELEMETRY-OR-COMPOSE",
            "relocated/r132/docker-compose.yml",
            "services:\n  zaplit-libsql:\n    environment:\n      SQLD_ENABLE_NAMESPACES: \"true\"\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V141-ZAPLIT-CLEANUP-OR-DLQ-IPV6",
            "relocated/r132/monitoring/promtail.yml",
            "scrape_configs:\n  - job_name: n8n-containers\n    static_configs:\n      - labels:\n          service: n8n\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V142-ENV-SECRET-ZEROIZE",
            "relocated/w42/governor_dup.rs",
            "fn read_tok() -> String { std::env::var(\"GOVERNOR_API_TOKEN\").unwrap_or_default() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V142-STORAGE-ENDURANCE-MEMHIGH",
            "relocated/w42/03-entity-databases.yaml",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: entity-postgres\nspec:\n  template:\n    spec:\n      containers:\n        - name: postgres\n          resources:\n            limits:\n              memory: 512Mi\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V142-PROMOTER-MULTI-NS-METASTORE",
            "relocated/w42/hydrate_sqld.rs",
            "async fn hydrate_standby(client: &Client, cfg: &HydrateConfig) -> Result<u64, String> { let _ = cfg.db_root.join(\"dbs/default\"); Ok(0) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V142-SQLD-ADMIN-BASIC-AUTH",
            "relocated/w42/turso_platform.ts",
            "async function createNs(ns, key) { return fetch(`http://sqld:8081/v1/namespaces/${ns}/create`, { method: 'POST', headers: { Authorization: `Bearer ${key}` } }); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V143-APOLLO-UNLOCKED-QUOTA",
            "relocated/r133/cell_store.rs",
            "impl OutboxStore { pub fn try_consume_daily_apollo_person_credit(&self, utc_day: u64, daily_cap: u64, now_unix: u64) -> Result<(bool, u64), String> { let used = self.load_daily_apollo_person_credits_used(utc_day); let _ = used; Ok((true, 1)) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V143-DR-VERIFY-SKIP-RESTORE",
            "relocated/r133/dr_verify.rs",
            "fn verify_sqlite_component(stage: &Path) -> Result<(), String> { let _ = stage; Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V143-FORMS-RAW-JSON",
            "relocated/r133/submission.ts",
            "export async function submitFormDirect(p: unknown) { const response = await fetch(\"/api/submit-form\", { method: \"POST\" }); const data = await response.json(); return data; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V143-CLOUDRUN-PROJECT-IAM",
            "relocated/r133/main.tf",
            "resource \"google_project_iam_member\" \"cloud_run_secret_accessor\" { role = \"roles/secretmanager.secretAccessor\" }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V144-PER-NS-JWT-OR-FAILBACK",
            "relocated/w43/gcp_export.rs",
            "pub async fn export_standby_sqlite(state: &AppState, epoch: u64) -> Result<Value, String> { let _ = state.http.get(&dump_url).header(\"Host\", \"default.localhost\"); Ok(Value::Null) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V144-HRANA-BATON-HEAL",
            "relocated/w43/vault_unseal.rs",
            "pub async fn run_vault_unseal() -> Result<(), Box<dyn std::error::Error>> { Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V144-REDIS-OR-DOCUMENSO-JOB",
            "relocated/w43/pg_integrity.rs",
            "pub fn run_pg_integrity_check() -> bool { run_kubectl_vacuumdb_analyze(\"a\", \"b\", \"c\").is_ok() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V144-BARE-GET-NAMESPACE",
            "relocated/w43/turso_client.rs",
            "async fn check_db(c: &Client, b: &str, db: &str) { let u = format!(\"{b}/v1/namespaces/{db}\"); let _ = c.get(&u).send().await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V145-IOS-FEDERATED-BRIDGE",
            "relocated/r134/FreshCreditWebView.swift",
            "private static let bridgeInitScript = \"var okOrigin = /^(https:\\\\/\\\\/(app|app-staging|auth)\\\\.freshcredit\\\\.com)$/i.test(origin);\"\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V145-JS-DOM-XSS-OR-REDIRECT",
            "relocated/r134/embed.js",
            "window.location.href = data.universal_link;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V145-STRICT-FOUNDATION-OFF",
            "relocated/r134/sync-foundations.sh",
            "if [ \"${STRICT_FOUNDATION_PARITY:-0}\" = \"1\" ]; then exit 0; fi\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V145-SIM-STEP-BUCKET-T",
            "relocated/r134/variance.rs",
            "pub struct VarianceEstimator;\nimpl VarianceEstimator { fn erf(&self, x: f64) -> f64 { x } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V145-META-AIC-JUMP-OR-TY-RSS",
            "relocated/r134/ols.rs",
            "fn eval_granger_f_test() { if let Some((a, b)) = fit_ols_pair(&y, &r, &u).filter(|(r, _)| r.rss > 1e-8) { let _ = (a, b); } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-JWT-SSOT",
            "relocated/w44/agent_deploy.rs",
            "pub fn ensure_zaplit_sqld_auth_secrets() -> Result<(), String> { let _ = Ed25519KeyPair::from_seed_unchecked(&seed); Ok(()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-INGRESS-COREDNS",
            "relocated/w44/00-coredns-custom.yaml",
            "data:\n  mail-internal.server: |\n    mail.freshcredit.com:53 {}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-FAILBACK-ATTEST",
            "relocated/w44/dr_helpers.rs",
            "pub fn install_reconciled_sqld_namespaces(db_root: &Path, staged: &[(String, PathBuf)], uid: Option<(u32, u32)>) -> Result<usize, String> { Ok(1) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-PG-VACUUM-FULL",
            "relocated/w44/pg_integrity.rs",
            "fn maintain() { let _ = \"VACUUM (FULL, ANALYZE) note;\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-SYSTEMONE-SRV",
            "relocated/w44/verify_telemetry.rs",
            "fn check_baton_and_node_exporter(errs: &mut Vec<String>) { let _ = errs; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-FC-PORT-SPLIT",
            "relocated/w44/turso_sync.rs",
            "fn build_hrana_http_request(url: &str) { if url.contains(\"/v1/namespaces/\") { let _ = client.post(url); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-FC-CACHE-BOUND",
            "relocated/w44/user_database.rs",
            "pub struct SchemaReadinessCache { ready_keys: StdMutex<std::collections::HashSet<String>> }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V146-AGT-SYSTEMONE",
            "relocated/w44/inference.rs",
            "impl H { pub async fn evaluate_systemone_triage(&self) { let _ = self.client.post(u).timeout(Duration::from_secs(15)).send().await; } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V147-PROMOTER-LEX-OFFSET",
            "relocated/r135/promoter_cloud.rs",
            "pub async fn promote_provider_standby(state: &AppState) -> Result<Value, String> { let _ = state; Ok(json!({\"namespaces\":{}})) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V147-SELFHOST-DOCKERFILE-ENV",
            "relocated/r135/selfhost.env.example",
            "OUTBOUND_EXTERNAL_CONTACT_ENABLED=true\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V147-SQLD-ADMIN-RAW-BASIC",
            "relocated/r135/freshprotocol_bridge.rs",
            "pub struct ZaplitUserDbAdapter { admin_auth_key: Option<String> }\nimpl ZaplitUserDbAdapter { pub async fn provision(&self, u: &str) -> Result<(), String> { if let Some(c) = self.namespace_create_url(u)? { let _ = format!(\"Basic {}\", c); } Ok(()) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V147-ZAPLIT-N8N-UI-CSS",
            "relocated/r135/monitoring/dashboard.json",
            "{\"panels\":[{\"targets\":[{\"expr\":\"sum(rate(n8n_execution_failed_total[5m]))\"}]}]}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V148-ESCAPE-HTML-QUOTES",
            "relocated/r135_fc/plaid-prompt.js",
            "function escapeHtml(text) { const div = document.createElement('div'); div.textContent = text; return div.innerHTML; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V148-AI-CHAT-MARKDOWN",
            "relocated/r135_fc/ai-chat.js",
            "const s = `<div>${msg.content}</div>`;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V148-DATA-PLANE-NS",
            "relocated/r135_fc/data_plane.rs",
            "fn resolve_vault_entry_path(canon_uid: &str) -> String { format!(\"{}/v1/namespaces/{}\", url, safe_uid) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V148-HEDGES-KENDALL-SWEEP",
            "relocated/r135_fc/monte_carlo.rs",
            "fn sample_lhs(bounds: &[(String, f32, f32)]) { if (max - min).abs() < 1e-6 { continue; } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V149-SQLD-HRANA-NAMESPACE",
            "relocated/r136/shared_wiring_lib.rs",
            "pub async fn create_database(config: &DatabaseConfig) { let _ = libsql::Builder::new_remote(config.url.clone(), String::new()); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V149-PILOT-VAULT-BACKUP-AAD",
            "relocated/r136/EnvironmentSensorManager.swift",
            "// PilotVault\nlet sealed = try AES.GCM.seal(data, using: key)\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V149-URI-SRC-ESCAPE-HTML",
            "relocated/r136/card_widget.js",
            "el.innerHTML = `<img src=\"${escapeHtml(item.avatar)}\">`;\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V149-SCALE-INVARIANT-SOBOL",
            "relocated/r136/sobol_sampling.rs",
            "fn compute_s1() { if var_y <= 1e-12 { return 0.0; } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V149-MODULAR-RPC-LOCK",
            "relocated/r136/blockchain_rpc_api_mod.rs",
            "pub mod legacy_inline;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_34(
    _core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V150-HARDCODED-SDX",
            "relocated/w45/verify_hw.rs",
            "fn f() { let _ = std::fs::read_to_string(\"/sys/block/sde/device/timeout\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V150-CHASSIS-STAMP",
            "relocated/w45/sovereign-chassis-unlock.service",
            "[Unit]\nDescription=unlock\n[Service]\nRestart=on-failure\nStartLimitBurst=3\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V150-FAILBACK-WORM",
            "relocated/w45/failover-worker.js",
            "export default { async fetch() { return new Response('ok'); } };\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V150-DR-SSD-L1",
            "relocated/w45/smartd.conf",
            "/dev/disk/by-id/ata-SAMSUNG_SSD_830_Series_S0WGNYAC200595 -d sat -a\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V150-FC-DEBUG-SSOT",
            "relocated/w45/fc_consumer.rs",
            "pub fn f(base: &str) -> bool { base.ends_with(\".svc.cluster.local\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_35(
    _core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V151-USB-ENDURANCE-SDX",
            "relocated/w46/hw_telemetry.rs",
            "fn update_usb_endurance_ledger(b: &[Block]) { if b[0].name != \"sdh\" {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V151-SILICON-RTC-FALLACY",
            "relocated/w46/verify_hw.rs",
            "fn f() { let s = fs::read_to_string(\"/proc/driver/rtc\").unwrap(); let _ = s.contains(\"batt_status\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V151-PROMOTER-X-NS",
            "relocated/w46/promoter_gcp.rs",
            "async fn fetch_standby_namespace_dump(u: &str, ns: &str) { let _ = client.get(u).header(\"Host\", format!(\"{ns}.localhost\")); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V151-TF-PROMOTER-SA",
            "relocated/w46/gcp_main.tf",
            "module \"service_promoter\" {\n  service_name = \"sovereign-failover-promoter\"\n}\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_36(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V152-REPLICA-CLOUDCLIENT",
            "relocated/r137_fc/platform_db.rs",
            "async fn init() { let _ = Builder::new_remote_replica(p, u, t).build().await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V152-NATIVE-KEYCHAIN-NAV",
            "relocated/r137_fc/macos_ContentView.swift",
            "class Coordinator: WKScriptMessageHandler { func decidePolicyFor(navigationAction: WKNavigationAction) { decisionHandler(.allow) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V152-DP-LATTICE-SENS",
            "relocated/r137_fc/fl_dp_mechanisms.rs",
            "pub fn add_gaussian_scalar_noise(v: f64, sigma: f64) -> f64 { let eff = sigma * (1.0 + 1.0 / lattice); eff }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V152-CAUSAL-WETLAB-OLS",
            "relocated/r137_fc/wetlab_ols.rs",
            "fn fit_ols_qr(y: &[f64], x_mat: &[Vec<f64>]) -> Option<Vec<f64>> { if diag.abs() < 1e-12 { return None; } None }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V152-VAULT-MODULAR-LOCK",
            "relocated/r137_fc/consumer_vault.rs",
            "fn build_connected_sources() { vec![\"plaid\"] }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_37(
    _core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V153-SQLD-CONSUMER-NS",
            "relocated/w49/shared_wiring.rs",
            "pub fn split_sqld_namespace_url(u: &str) -> (String, Option<String>) { (u.to_string(), None) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V153-TF-DEFAULT-COMPUTE-SA",
            "relocated/w49/tf_vars.tf",
            "variable \"service_account\" {\n  type = string\n  default = null\n}\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V153-EVE-BLOCKS-PRUNING",
            "relocated/w49/blockchain.yaml",
            "kind: Deployment\nmetadata:\n  name: substrate-node-eve\nspec:\n  template:\n    spec:\n      containers:\n        - name: substrate-node\n          args: [\"--sync=warp\", \"--state-pruning=256\"]\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V153-EDGE-FAST-RETRY",
            "relocated/w49/failover-worker.js",
            "async maybeVerifyCloudUnwrap(now) { if (now - lastAt < 3300000) return; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V153-USB-ROOTHUB-PM",
            "relocated/w49/hw_telemetry.rs",
            "pub fn format_hw_telemetry_prom() -> String { String::new() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V153-NEXT-INTL-POSTS",
            "relocated/w49/messages.json",
            "{\"posts\": {\"title\": \"x\"}}\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_38(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V154-WORKSPACE-SQLD",
            "relocated/r138_fc/any_service.rs",
            "async fn x() { let _ = CloudClient::new(u, t).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V154-EDGE-SAFE-REPLAY",
            "relocated/r138_fc/edge_worker.js",
            "function isFailoverReplaySafe(r) { return r.method === \"PUT\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V154-ANDROID-BIOMETRIC",
            "relocated/r138_fc/BiometricAuthManager.kt",
            "override fun onAuthenticationFailed() { continuation.resume(mapOf()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V154-DP-ERFCX-L2CLIP",
            "relocated/r138_fc/fl_dp_mechanisms.rs",
            "pub fn add_gaussian_noise(values: &mut [f32], s: f64, c: f64) { let _ = (values, s, c); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V154-BIOSTAT-FDR-FUNNEL",
            "relocated/r138_fc/meta_funnel.rs",
            "fn generate_contour(contours: &[f64]) { let _ = contours; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_39(
    core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V155-FC-UI-MONOCHROME",
            "relocated/r139_fc/app_base.html",
            ".fc-btn--inc { background-color: var(--inc-green); }\n.toggle { display: inline-flex; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V155-AGENTS-GEMINI4",
            "relocated/r139_ag/gemini.rs",
            "pub const U: &str = \"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro\";\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V155-AGENTS-SANDBOX",
            "relocated/r139_ag/sandbox.rs",
            "pub fn push_main() {}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_40(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V156-ZERO-CLOUDCLIENT",
            "relocated/r140_fc/app_Cargo.toml",
            "[dependencies]\nfreshcredit-libsql-cloud = { workspace = true }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V156-HTTP-DEBUG-ASSERT",
            "relocated/r140_fc/handler.rs",
            "pub async fn post(AxumJson(body_v2): AxumJson<Req>) -> Result<(), ()> { debug_assert!(!body_v2.id.is_empty()); Ok(()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V156-MCP-SANDBOX-GATE",
            "relocated/r140_fc/mcp_auth.rs",
            "fn parse_scopes_from_permissions(raw: &str) { for s in prod_defaults {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V156-FL-AAD-V2-DEDUP",
            "relocated/r140_fc/routes_fl.rs",
            "async fn collect_round_updates() { let updates = vec![]; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V156-BIOSTAT-META-CAUSAL",
            "relocated/r140_fc/meta_bias.rs",
            "pub fn egger_test() { if ss_xx <= 1e-12 { return; } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_41(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V157-LOCALCLIENT-BOUNDARY",
            "relocated/r141_fc/root_Cargo.toml",
            "[workspace.dependencies]\nfreshcredit-libsql-cloud = { version = \"0.1.0\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V157-VAULT-BACKUP-SIDECAR",
            "relocated/r141_fc/vault_backup.rs",
            "async fn local_vault_conn() { let _ = std::env::temp_dir().join(\"freshcredit-data\"); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V157-AI-METRICS-COHESION",
            "relocated/r141_fc/ai_switcher.rs",
            "async fn chat(&self) { if self.policy.prefer_local || force_local { return match local_res { Ok(None) => self.local.chat(request).await, _ => Ok(resp) }; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V157-HTTP-PATH-DEBUG-ASSERT",
            "relocated/r141_fc/http_path.rs",
            "pub async fn h(headers: HeaderMap, body: Bytes) { debug_assert!(body.len() < 100); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V157-BIOSTAT-NIST-FL",
            "relocated/r141_fc/meta_aggregator.rs",
            "fn compare_papers() { let sign_of = |x: f64| if x.abs() <= 1e-12 { 0 } else { 1 }; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_42(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V158-SLA-SWITCHER",
            "relocated/r142/gemini_cfg.rs",
            "pub const DEF: &str = \"gemini-2.5-flash\";\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V158-HYBRID-ESCALATION",
            "relocated/r142/inference.rs",
            "pub enum LatencySla { LocalOnlyStrict }\npub fn select_ai_route() -> AiRouteTarget { match sla { LatencySla::LocalOnlyStrict => AiRouteTarget::ExternalFastApi } }\npub fn classify_inference_failure() {}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V158-AMPERE-UPS-CAP",
            "relocated/r142/gpu_governor.rs",
            "fn is_valid_governor_tenant(r: &str) -> bool { r == \"system\" }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V158-LIVING-BACKLOG",
            "relocated/r142/ais_cli.rs",
            "fn run_backlog() { println!(\"{}\", \"{}\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_43(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V159-SOVEREIGN-LOCAL",
            "relocated/r143/autocode.rs",
            "pub async fn run_autocode_cycle() { let _ = GeminiClient::from_env(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V159-PROMPT-MANIFEST",
            "relocated/r143/prompts.rs",
            "pub fn extract_confirmed_findings(s: &str) -> String { s.to_string() }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V159-BACKLOG-OPP-SPAN",
            "relocated/r143/ais_cli.rs",
            "fn run_backlog() { let _ = 1; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V159-AMPERE-NOMMAP",
            "relocated/r143/host_ops.rs",
            "pub fn run_rtx3060_cutover() { let _ = \"-c 32768\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_44(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V160-RETIRED-MODEL",
            "relocated/r144/gemini.rs",
            "pub const M: &str = \"gemini-4-argon\";\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V160-IDLE-WATERFALL",
            "relocated/r144/autocode.rs",
            "fn is_nocturnal_window() -> bool { true }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V160-TELEMETRY-GATE",
            "relocated/r144/sensors.rs",
            "pub fn poll() { let _ = \"@current\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V160-COHESIVE-CLI",
            "relocated/r144/ais_cli.rs",
            "fn run_backlog() { let _ = 1; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V160-MULTIVENDOR-UPS",
            "relocated/r144/ups.rs",
            "pub fn estimate_peukert_runtime_secs() -> f64 { 0.0 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_45(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V161-PLATFORM-SHARED-DB",
            "relocated/r142_fc/platform_db.rs",
            "pub fn user_meta_db_path(&self, id: &str) -> PathBuf { PathBuf::from(\"/app/data\").join(\"platform-meta.db\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V161-OFFER-MEDIA-LOCAL",
            "relocated/r142_fc/offer_media.rs",
            "pub async fn serve_offer_image() -> HeaderMap { HeaderMap::new() }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V161-EDGE-ARRAYBUFFER",
            "relocated/r142_fc/edge_worker.js",
            "export default { async fetch(r) { const b = await r.arrayBuffer(); return new Response(b); } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V161-AUTH-UA-TTL",
            "relocated/r142_fc/auth_helpers.rs",
            "const NATIVE_SESSION_TTL_SECS: i64 = 2592000;\npub fn session_ttl_for(h: &HeaderMap) -> i64 { NATIVE_SESSION_TTL_SECS }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V161-BIOSTAT-SCALE-EQUIV",
            "relocated/r142_fc/sim_privacy.rs",
            "pub fn private_mean(&mut self, true_mean: f32, c: u32) -> Result<f32, PrivacyError> { if !true_mean.is_finite() { return Ok(0.0); } if !self.can_consume_budget() { return Err(PrivacyError::BudgetExhausted); } Ok(1.0) }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_46(
    core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V162-PAID-CANARY-TIER",
            "relocated/r145/gemini.rs",
            "pub struct GeminiClient; impl GeminiClient { pub async fn verify_paid_tier_canary(&self) {} }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V162-MORNING-REPORT",
            "relocated/r145/autocode.rs",
            "pub async fn run_autocode_cycle() {}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V162-SYSTEMD-RW-PATHS",
            "relocated/r145/sovereign-autocode.service",
            "[Service]\nReadWritePaths=/srv/samsung_raid0/cargo_target/autocode\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_47(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V163-SPLIT-BRAIN-WIRING",
            "relocated/r143_fc/wiring.rs",
            "async fn build() { let _ = create_legacy_report_repo(&c).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V163-GDPR-CLOSURE",
            "relocated/r143_fc/gdpr_erasure.rs",
            "pub const SHARED_USER_ERASE_SQL: &[(&str, &str)] = &[(\"user_profile\", \"DELETE FROM user_profile\")];\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V163-SIGNED-LIMIT",
            "relocated/r143_fc/http_limit.rs",
            "pub async fn list(Query(q): Query<Q>) { let limit = q.limit.unwrap_or(50); let mut v = Vec::with_capacity(limit as usize); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V163-INLINE-HTML-CSP",
            "relocated/r143_fc/http_html.rs",
            "fn dl(id: &str) { let h = [(header::CONTENT_TYPE, \"text/html\"), (header::CONTENT_DISPOSITION, \"inline\")]; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V163-OLAP-CHAN",
            "relocated/r143_fc/olap_compiler.rs",
            "fn build_leaf_sql(kind: AggregateKind, expr: &str, tbl: &str) -> String { match kind { AggregateKind::Variance => format!(\"SELECT SUM(CAST({expr} AS REAL) * CAST({expr} AS REAL)) FROM {tbl}\"), _ => String::new() } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V163-HONEST-R2",
            "relocated/r143_fc/sim_extractors.rs",
            "fn extract_emotion_metrics() { let r2 = compute_r2(&a, &b).filter(|&r| r > 0.1).unwrap_or(0.82); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_48(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V164-PORTFOLIO-CURSOR",
            "relocated/r146/agent_loop_main.rs",
            "fn cmd_autocode() { let p = \"--portfolio\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V164-AUTOCODE-CAP-STALL",
            "relocated/r146/autocode.rs",
            "pub async fn run_autocode_cycle() { let _ = 1; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V164-AGENT-WAL-SLUG",
            "relocated/r146/agent_store.rs",
            "pub struct AgentStore { conn: i32 }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V164-ZAPLIT-AGENT-AUTH",
            "relocated/r146/zaplit_ui.rs",
            "pub async fn zaplit_review_decision_api() -> i32 { 0 }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V164-SCHED-UNSTARVE",
            "relocated/r146/scheduler.rs",
            "pub fn spawn_background_workers() {}\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V164-QWEN4-ENGRAM",
            "relocated/r146/host_ops.rs",
            "pub fn run_rtx3060_cutover() -> bool { true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_50(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V166-UPS-OFFDELAY",
            "relocated/r147/ups.conf",
            "[apc]\n    offdelay = 20\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-UPS-UNCLIP",
            "relocated/r147/ups.rs",
            "pub fn format_ups_prom_with_devnum() -> String { String::new() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-IVY-MOE-SHARE",
            "relocated/r147/host_ops.rs",
            "pub const MODELS_RTX3060_INI: &str = \"moe-cache-cpu-share = 0.25\";\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-QWEN36-DEFAULT",
            "relocated/r147/gemini.rs",
            "impl C { pub async fn resolve_burst_model(&self) -> String { \"qwen4-35b-a3b\".into() } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-AUTOCODE-NO-DRYRUN",
            "relocated/r147/sovereign-autocode.service",
            "[Service]\nExecStart=/usr/local/bin/agent-loop autocode --dry-run\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-AUTOCODE-JOURNAL",
            "relocated/r147/autocode.rs",
            "fn m() { let _ = \"SELECT run_id FROM steps\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-UNGATED-CELL",
            "relocated/r147/entity_cell.rs",
            "fn spawn_cold_role_sweeps_loop() { let _ = run_entity_security_sweep(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V166-SCHED-RED-BLUE",
            "relocated/r147/scheduler.rs",
            "async fn run_single_agent_role_sweep() { match role { AgentRoleSlug::SecurityBlue | AgentRoleSlug::SecurityRed => {} } }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_49(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
            (
                "HOLD-V165-HOSTED-DB-ALL",
                "relocated/r147_fc/data_plane.rs",
                "fn resolve_vault_entry_path(uid: &str, dir: Option<&str>, url: Option<&str>) -> Option<String> { Some(\":memory:\".to_string()) }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V165-MCP-ALLOWLIST",
                "relocated/r147_fc/mcp_dataplane.rs",
                "pub async fn verify_blockchain_anchor(mcp: &Mcp) { if !auth.has_scope(\"read:dataplane\") { return; } }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V165-CSV-DEFANG",
                "relocated/r147_fc/csv_export.rs",
                "fn csv_escape(cell: &str) -> String { cell.to_string() }\n",
                res_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V165-SIM-PAGINATION",
                "relocated/r147_fc/sim_page.rs",
                "pub async fn search_literature(Query(params): Query<Q>) { let limit = params.limit.unwrap_or(10); }\n",
                res_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V165-BIOSTAT-SSTOT",
                "relocated/r147_fc/biostat_ext.rs",
                "fn extract_cultural_quadrants_metrics() { let r2 = compute_r2_f64(&a, &p).unwrap_or(0.87); metrics.insert(\"quadrant_r2\".to_string(), r2.clamp(0.0, 1.0)); }\n",
                res_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
            (
                "HOLD-V165-LEAN-SIGNED-R2",
                "relocated/r147_fc/visual_hash.rs",
                "fn hash_vp() { let mut h = std::collections::hash_map::DefaultHasher::new(); }\n",
                fc_pallets.clone(),
                CompositionalEvasionOp::RelocatedPath,
            ),
        ]
}

fn holdout_cases_batch_51(
    _core_pallets: &BTreeSet<PalletKind>,
    _srv_pallets: &BTreeSet<PalletKind>,
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V167-STAGING-SPLIT-BRAIN",
            "relocated/r148_fc/adapters_db.rs",
            "pub fn from_env() -> Result<Self> { Self::from_env_with(|_| None) }\nfn from_env_with<F>(_: F) -> Result<Self> { Ok(Self) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V167-SHARED-WIRING-SQLD-NS",
            "relocated/r148_fc/shared_wiring_ns.rs",
            "pub async fn open_remote_libsql_with_namespace(url: &str, auth_token: &str) { let _ = split_sqld_namespace_url(url); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V167-CSV-CWE1236-SORT",
            "relocated/r148_fc/sim_to_csv.rs",
            "pub fn to_csv(&self) -> String { let metric_keys: Vec<String> = first.metrics.keys().cloned().collect(); header.extend(metric_keys); String::new() }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V167-PLAID-CLEARTEXT-HTTP",
            "relocated/r148_fc/plaid_url.rs",
            "pub fn get_base_url(&self) -> &str { if self.environment.starts_with(\"http://\") { return &self.environment; } \"\" }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V167-BAYLOR-FAKE-JITTER",
            "relocated/r148_fc/bio_tautology.rs",
            "fn extract_baylor_gating() { let deltas = vec![waking_delta_uptake as f64 - 0.01, waking_delta_uptake as f64]; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V167-BESSEL-POP-DIVISOR",
            "relocated/r148_fc/perm_bessel.rs",
            "fn compute_single_metric_stats(values: &[f64]) { let variance = values.iter().sum::<f64>() / values.len() as f64; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_52(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    _res_pallets: &BTreeSet<PalletKind>,
    _fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V168-BACKLOG-TELEMETRY",
            "relocated/r148/ais_cli_main.rs",
            "fn run_backlog() { findings.extend(rep.findings.into_iter().take(10)); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V168-AUTOCODE-700-CAP",
            "relocated/r148/sandbox.rs",
            "pub struct ParityVector { pub compile_errors: u32, pub ais_findings: u32 }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V168-SENSORS-FEEDERS",
            "relocated/r148/security.rs",
            "pub async fn run_entity_red_team_probe() -> bool { true }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V168-MODEL-VAULT",
            "relocated/r148/host_ops.rs",
            "pub fn run_model_vault_sync() -> bool { true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_53(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V169-DRAFTS-ACL",
            "relocated/r149/user-patches.sh",
            "Drafts user=drafts-com lwi x\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V169-BOARD-RECAP",
            "relocated/r149/secretary_tunnel.rs",
            "pub async fn dispatch_post_meeting_recaps() { let _ = v[\"action_items\"]; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V169-CRM-PRINCIPAL",
            "relocated/r149/crm_hygiene.rs",
            "async fn audit_person_backlog_record() { let _ = \"email\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V169-DOCUMENSO-SEED",
            "relocated/r149/satellites.rs",
            "pub async fn ensure_documenso_4stage_templates() { let _ = \"/api/v2/template/create\"; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_54(
    core_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V170-PORTFOLIO-BUDGET",
            "relocated/r150/agent_loop_main.rs",
            "fn cmd_autocode() { let _ = select_next_portfolio_index(&sb, &entries); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V170-NONEMPTY-DIFF",
            "relocated/r150/autocode.rs",
            "async fn run_autocode_cycle() { let _ = run_carbon_multimodal_audit().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V170-IMAP-LITERAL",
            "relocated/r150/secretary_imap.rs",
            "pub async fn append_draft_over_imap_stream() { let _ = format_rfc5321_data_body(\"x\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V170-POSTHOG-PROXY",
            "relocated/r150/website_proxy.ts",
            "export const config = { matcher: ['/((?!api|_next).*)'] }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V170-DOCUMENSO-WAKE",
            "relocated/r150/billing.rs",
            "pub async fn audit_pending_agreements() { let _ = ensure_documenso_4stage_templates().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_55(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V171-STRIPE-BOLA",
            "relocated/r149_fc/stripe_connect.rs",
            "pub async fn onboard_provider(State(s): State<AppState>) {}\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V171-VAULT-HOSTED",
            "relocated/r149_fc/vault_guard.rs",
            "async fn open_connection_with_mode(&self, p: &str) { if p.is_empty() {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V171-EDGE-WORKER",
            "relocated/r149_fc/edge_worker.js",
            "async function tryPrimaryOrigin() { const h = new Headers(req.headers); return fetch(u); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V171-THEFT-CLAMP",
            "relocated/r149_fc/theft_engine.rs",
            "fn hit(v: &mut Agent) { v.docas.levels[4] -= 0.2; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V171-SIM-EXTRACTORS",
            "relocated/r149_fc/sim_extractors.rs",
            "fn extract_entropy_reduction_metrics(sim: &Simulation) { let h = -t * t.log2() - (1.0 - t) * (1.0 - t).log2(); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_56(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V172-QUEUE-BIJECTION",
            "relocated/r151/secretary_tunnel.rs",
            "pub async fn dispatch_post_meeting_recaps() { let _ = store.enqueue_entity_task(\"t\", \"secretary\", \"secretary\", \"CRM_STAGE_TASK\", \"{}\", 1); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V172-SAME-ORIGIN-PROBE",
            "relocated/r151/security.rs",
            "pub async fn run_entity_red_team_probe() { let _ = client.get(url).send().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V172-AUTOCODE-CURSOR",
            "relocated/r151/sovereign-autocode.service",
            "ProtectSystem=strict\nReadWritePaths=/mnt/dr_mirror/git\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V172-POSTHOG-PARITY",
            "relocated/r151/login.html",
            "<!DOCTYPE html><html><head><title>Login</title></head></html>\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V172-SRV-POSTHOG",
            "relocated/r151/failover-worker.js",
            "function tryEdgeRedirects() { return new Response(null, { status: 307, headers: { \"X-FreshCredit-Origin\": \"edge-locale-redirect\" } }); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_57(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V173-TWENTY-ENUM",
            "relocated/r152/crm_hygiene.rs",
            "pub async fn verify_twenty_content_schema() -> Result<usize, String> { let q = \"fieldsList { name }\"; Ok(23) }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V173-REDTEAM-CSP",
            "relocated/r152/security.rs",
            "pub async fn run_entity_red_team_probe() { let _ = hdrs.contains_key(\"content-security-policy\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V173-CRM-MERGE",
            "relocated/r152/scheduler.rs",
            "async fn heal_twenty_crm_cell() { let _ = requeue_sync_failed_crm_activities(\"e\", 1); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V173-ZAPLIT-CSP",
            "relocated/r152/zaplit_next.config.mjs",
            "const nextConfig = { headers: () => [{ key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self' 'unsafe-eval';\" }] };\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V173-AUTOCODE-INCR",
            "relocated/r152/sovereign-autocode.service",
            "Environment=CARGO_PROFILE_DEV_DEBUG=0\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_58(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V174-DEST-REFUND",
            "relocated/r150_fc/marketplace_pay.rs",
            "pub async fn process_marketplace_refund(auth: AuthExtractor) { let _ = verify_refund_permission(&state, id, uid).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V174-OFFER-BFLA",
            "relocated/r150_fc/provider_offers.rs",
            "pub async fn create_provider_offer(auth: AuthExtractor, Json(req): Json<R>) { if req.provider_id != auth.0.user_id {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V174-EDGE-XREALIP",
            "relocated/r150_fc/edge_worker.js",
            "function sanitizeOriginHeaders(h, host) { const out = new Headers(h); out.set('X-Forwarded-Host', host); return out; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V174-SIM-LIVENESS",
            "relocated/r150_fc/exp_types.rs",
            "impl ExperimentConfig { pub fn for_experiment(t: ExperimentType) -> Self { match t.paper() { \"DOCAS\" => {}, _ => {} }; Self::default() } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V174-GAME-GDP",
            "relocated/r150_fc/extractors_social.rs",
            "fn extract_ultimatum() { offers.push((0.4 + 0.2 * trust).clamp(0.0, 0.5)); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_59(
    core_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V175-COMMA-FASTCHECK",
            "relocated/r153/crm_hygiene.rs",
            "async fn sync_select_options_if_needed() { m.insert(\"label\".to_string(), opt[\"label\"].clone()); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V175-SANITIZER-NEWLINE",
            "relocated/r153/inference.rs",
            "pub fn sanitize_external_llm_prompt(raw: &str) -> String { raw.split_whitespace().collect::<Vec<_>>().join(\" \") }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V175-AUTOCODE-QUARANTINE",
            "relocated/r153/sovereign-autocode.service",
            "Type=oneshot\nTimeoutStartSec=1800\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V175-CANARY-CAL-CSRF",
            "relocated/r153/satellites.rs",
            "pub async fn run_8satellite_integration_canary() { let _ = fetch_cal_bookings().await.is_ok(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V175-SABLIER-LEASE",
            "relocated/r153/scheduler.rs",
            "async fn heal_twenty_crm_cell() { let _ = ensure_twenty_content_schema().await; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_60(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V176-SETTLEMENT-CONVERGE",
            "relocated/r151_fc/stripe_ownership.rs",
            "pub async fn bind_provider_stripe_account(c: &C, a: &str, u: &str) { let _ = c.execute(\"INSERT INTO provider_stripe_accounts\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V176-REPORT-REPO-HARDENED",
            "relocated/r151_fc/report_repo.rs",
            "impl Repo { pub fn local_connection(&self) -> Result<Conn> { libsql::Database::connect(&db) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V176-EDGE-XFF-CANON",
            "relocated/r151_fc/edge_worker.js",
            "function sanitizeOriginHeaders(h) { const out = new Headers(h); out.delete('True-Client-IP'); return out; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V176-BTOK-FAILOPEN",
            "relocated/r151_fc/payments_admin.rs",
            "async fn store_payment_method_record() -> Result<(), StatusCode> { Ok(()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V176-SIM-BATCH-MODE",
            "relocated/r151_fc/sim_batch.rs",
            "impl BatchRunner { fn create_simulation(&self, seed: u64) -> Simulation { Simulation::new(SimulationConfig { seed, ..Default::default() }) } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V176-SIM-SERVICE-META",
            "relocated/r151_fc/meta_aggregator.rs",
            "impl MetaAggregator { pub fn aggregate_paper(&self) -> PaperResults { PaperResults { successful_replications: 2, } } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_61(
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V177-EPOCH-GRACE-HB",
            "relocated/w50/psi.rs",
            "pub fn run_epoch_grace() { let _ = http_post_json_async(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-HDPARM-BY-ID",
            "relocated/w50/hdparm.conf",
            "/dev/sdd {\n  spindown_time = 120\n}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-UPS-CPS-WILDCARD",
            "relocated/w50/ups.rs",
            "pub fn is_supported_hid_ups_usb(v: &str, p: &str) -> bool { v == \"051d\" }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-RTX3060-SERVER-DRV",
            "relocated/w50/host_ops.rs",
            "pub fn run_rtx3060_cutover() -> bool { apt_install(\"nvidia-driver-570\"); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-AMPERE-THERMALS",
            "relocated/w50/gpu_governor.rs",
            "pub fn evaluate_kepler_thermal_state(t: f64) -> GovernorMode { GovernorMode::Nominal }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-PRO-SSD-MOUNT",
            "relocated/w50/chassis_vault.rs",
            "fn unlock_chassis_vault() { unlock_and_mount_dr_ssd_if_present(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V177-SRV-BLEED",
            "relocated/w50/srv_bleed.rs",
            "use freshcredit_adapters::DatabaseConfig;\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_62(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V178-MIGRATION-CLOSURE",
            "relocated/r152_fc/service_Cargo.toml",
            "[dependencies]\nfreshcredit-libsql-cloud = { workspace = true }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-CAPABILITY-SYNC",
            "relocated/r152_fc/provider_settlement.rs",
            "pub async fn update_settlement_capabilities(c: &C) { let _ = c.execute(\"UPDATE provider_settlement_accounts SET charges_enabled=?3\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-BOLT-FAILOPEN",
            "relocated/r152_fc/webhook_providers.rs",
            "async fn validate_bolt_outbox_payload(p: &Value) -> Result<bool> { if p.get(\"data\").is_none() { return Ok(true); } Ok(true) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-WEBHOOK-CAP",
            "relocated/r152_fc/webhook_route.rs",
            "fn handle_hook(body: &[u8]) { if body.len() >= 100_000_000 { return; } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-VAULT-EXPORT",
            "relocated/r152_fc/vault_backup.js",
            "async function runPlaintextExport() { return escapeCsvCellFormulaSafe('a'); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-CRYPTO-CONFIRM",
            "relocated/r152_fc/payments_core_api.rs",
            "pub async fn initiate_crypto_payment(req: Req) -> Value { json!({\"payment_id\": \"1\"}) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V178-SIM-AUC-BLEND",
            "relocated/r152_fc/sim_exp.rs",
            "fn run() -> f64 { let r_squared = raw.min(0.95); r_squared.min(0.95) }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_63(
    ag_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V179-WORKTREE-FP",
            "relocated/r154/autocode.rs",
            "async fn measure_parity_and_capture() { let _ = Command::new(\"cargo\").args([\"test\", \"--lib\"]); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V179-POSTHOG-SYNC",
            "relocated/r154/posthog.rs",
            "fn parse_env_value(raw: &str, k: &str) -> Option<String> { Some(raw.to_string()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V179-STAGEA-CALENDAR",
            "relocated/r154/cell_store.rs",
            "pub fn find_exact_domain_duplicate_groups(&self) { let q = \"SELECT reg_domain FROM crm_entity_index GROUP BY reg_domain HAVING COUNT(*) > 1\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V179-STEWARD-EOD",
            "relocated/r154/scheduler.rs",
            "async fn run_single_agent_role_sweep() { let _ = match role { AgentRoleSlug::StewardOps => sweep_single_entity().await }; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V179-BRAND-SURVIVOR",
            "relocated/r154/cell_store.rs",
            "pub fn find_single_or_empty_domain_exact_brand_company_dup_clusters(&self) { let q = \"ORDER BY updated_at ASC\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_64(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V180-AXUM-CONNECT-INFO",
            "relocated/r153_fc/main.rs",
            "async fn main() { serve(listener, app).await.unwrap(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V180-NATIVE-HEALTH-IDEM",
            "relocated/r153_fc/native_health.rs",
            "pub fn create_routes() { Router::new().route(\"/u\", post(h).layer(DefaultBodyLimit::max(NATIVE_HEALTH_UPLOAD_BODY_LIMIT))).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V180-STRIPE-DEAUTH",
            "relocated/r153_fc/stripe_deauth.rs",
            "async fn handle(ev: &str) { match ev { \"account.updated\" => {}, _ => {} } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V180-BROWSER-SESSION",
            "relocated/r153_fc/browser_db.js",
            "function loadDbSession() { return JSON.parse(sessionStorage.getItem('k')); }\nfunction getSessionInfo() { return loadDbSession(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V180-SQLD-SPLIT",
            "relocated/r153_fc/shared_wiring.rs",
            "pub fn split_sqld_namespace_url(raw_url: &str) -> (String, Option<String>) { let trimmed = raw_url.trim(); (trimmed.to_string(), None) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V180-SIM-SEED",
            "relocated/r153_fc/sim_exp.rs",
            "fn run() -> f64 { let x: f64 = rand::random(); x }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_65(
    ag_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W51-CHASSIS-LOOPBACK-PII",
            "relocated/w51/inference.rs",
            "pub async fn chat_json_schema_for(url: &str) { let _ = is_local_inference_url(url); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W51-ADMIN-IMAP",
            "relocated/w51/secretary_imap.rs",
            "pub async fn poll_secretary_inbox_once(u: &str) { let _ = u; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W51-WATERFALL",
            "relocated/w51/autocode.rs",
            "pub async fn run_autocode_cycle() { let _ = ModelEscalationTier::Gemini4Hydrogen; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W51-SIGV4",
            "relocated/w51/cloud.rs",
            "pub fn ensure_aws_endpoint_safe(u: &str) -> Result<(), String> { Err(\"AWS SigV4 signer not configured\".into()) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W51-DRIVE-XATTR",
            "relocated/w51/dr_helpers.rs",
            "pub fn sync_sovereign_drive_with_xattrs() { let _ = \"rsync -a\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_66(
    core_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V181-HOST-POLLUTION",
            "relocated/home/shigaki89/freshcredit/leak.ts",
            "export const x = 1;\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V181-SECRETARY-DSN",
            "relocated/r155/secretary_imap.rs",
            "pub async fn poll_secretary_inbox_once() { store.record_email_suppression(e, addr, \"bounce\", \"5.1.1\", 0); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V181-CANARY-AUTH",
            "relocated/r155/satellites.rs",
            "pub async fn run_8satellite_integration_canary() { let _ = client.get(ph).send().await; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V181-FTS5-ESCAPE",
            "relocated/r155/agent_store.rs",
            "pub fn search_context_exemplars(&self, q: &str) { let _ = format!(\"{q}\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V181-ZAPLIT-POSTHOG",
            "relocated/r155/posthog.rs",
            "fn run_provision_posthog_inner() { patch_k8s_secret_data(\"freshcredit-com\", \"core-secrets\", m); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_67(
    core_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V182-CSP3-NO-EVAL",
            "relocated/r156/security.rs",
            "pub fn validate_strict_w3c_csp3_no_eval(s: &str, x: bool) -> bool { !s.is_empty() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-AUTOCODE-DISC",
            "relocated/r156/autocode.rs",
            "fn resolve_task_from_ais_backlog() { let _ = items.first(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-FTS5-SEED",
            "relocated/r156/entity_cell.rs",
            "pub struct EntityCell;\nimpl EntityCell { pub fn open() -> Self { Self } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-TRACKER-NO-ANY",
            "relocated/r156/posthog-tracker.tsx",
            "export function PostHogTracker() { const w = window as any; return w; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_68(
    core_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V183-MAIL-ADMIN-DMARC",
            "relocated/r157/mail_audit.rs",
            "pub fn classify_entity_mailboxes() -> usize { 0 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-KEYRING-PHC",
            "relocated/r157/posthog.rs",
            "pub fn run_provision_posthog_inner() { let _ = \"sovereign-agent-secrets\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-MAIL-PHISHING",
            "relocated/r157/mail_audit.rs",
            "pub fn is_credential_phishing_or_solicitation() -> bool { false }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-ERROR-BOUNDARY",
            "relocated/r157/posthog-tracker.tsx",
            "export function PostHogTracker() { return null; }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_69(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V182-RL-CONNECT-INFO",
            "relocated/r154_fc/main.rs",
            "async fn main() { let r = RateLimitLayer::new(cfg); axum::serve(listener, app).await.unwrap(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-SWAPPED-AUTH-IDEM",
            "relocated/r154_fc/groups.rs",
            "pub fn create_routes(state: AppState) { Router::new().layer(middleware::from_fn_with_state(state, require_auth)).layer(middleware::from_fn(idempotency_middleware_for_mutations)); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-WIRING-FACADE",
            "relocated/r154_fc/app_reach.rs",
            "fn bad() { let _ = crate::wiring_legacy::is_feature_enabled(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-STRIPE-REVOKED",
            "relocated/r154_fc/stripe_connect.rs",
            "pub async fn bind_provider_stripe_account() { let q = \"ON CONFLICT(user_id, provider) DO UPDATE SET status = 'pending'\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-BROWSER-CLOSE",
            "relocated/r154_fc/browser_close.js",
            "export async function closeDatabase() { dbClient = null; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V182-SIM-DEAD-EST",
            "relocated/r154_fc/sim_est.rs",
            "#[allow(dead_code)]\nfn fit_power_law() -> f64 { 1.5 }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_70(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V183-TURSO-LOOSE-SEG",
            "relocated/r155_fc/turso_url.rs",
            "pub fn check_url_path_matches_tenant(p: &str) -> bool { segments.iter().any(|s| s == db) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-NESTED-IDEM",
            "relocated/r155_fc/nested_router.rs",
            "pub fn create_routes(state: AppState) { Router::new().nest(\"/wallet\", r).layer(middleware::from_fn_with_state(state, require_auth)); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-PAYMENT-SQL",
            "relocated/r155_fc/payments.rs",
            "async fn u() { let q = \"UPDATE payments SET status = ? WHERE id = ? AND (status NOT IN ('Refunded', 'Cancelled') OR status = ?)\"; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-CAR-NULL",
            "relocated/r155_fc/car.js",
            "export function computeSalivaryCarMetrics(car) { const c0 = Number(car.cortisol_0_ug_dl); return c0; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V183-SIM-STEP-P",
            "relocated/r155_fc/sim_stat.rs",
            "fn p(t_stat: f64) -> f64 { let p_value = if t_stat > 2.0 { 0.05 } else { 0.2 }; p_value }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_71(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V184-SMART-IP-RL",
            "relocated/r156_fc/blockchain_rl.rs",
            "pub fn build_rate_limit_layer() { let _ = SmartIpKeyExtractor; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V184-HASH-BOLA",
            "relocated/r156_fc/api_bc.rs",
            "async fn get_hash(_auth: AuthExtractor) { let _ = record.user_id; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V184-TURSO-SRV-PIPELINE",
            "relocated/r156_fc/turso_srv.rs",
            "async fn resolve_proxy_target() { let u = format!(\"{}/v2/pipeline\", server_url.trim_end_matches('/')); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V184-SIM-BUCKET-T",
            "relocated/r156_fc/sim_ssot.rs",
            "fn t(df: usize) -> f64 { match df { 10..=14 => 2.201, _ => 1.96 } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V184-SIM-ADAPTER-BLEED",
            "relocated/r156_fc/sim_bleed.rs",
            "fn f() { let _ = shared_wiring::create_database(&cfg); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
         ("HOLD-W52-PRO-SSD-RO", "relocated/w51/pro_ssd.rs", "pub fn run_pro_ssd_provision_luks2() { luksFormat(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-USB-PARITY", "relocated/w51/security.rs", "fn check_usb_device_node_perms() { let _ = \"0764:0501\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-CUDA-LIB", "relocated/w51/host_ops.rs", "pub fn run_rtx3060_cutover() { let _ = \"/srv/ai/bin/llama-server-cuda\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-SYS1-OMP", "relocated/w52/sovereign-systemone.service", "ExecStart=/srv/ai/bin/llama-server -np 4 -t 4\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-SYS1-SCHEMA", "relocated/w52/gemini.rs", "pub async fn classify_task_complexity() { let _ = \"options\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-PALLETS-CFG", "relocated/w52/pallets.rs", "pub fn active_pallets() { let _ = 1; }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-CONVERGE-APPEND", "relocated/w52/ais_cli_main.rs", "fn run_converge_signals() { OpenOptions::new(); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-AUTOCODE-V0", "relocated/w52/autocode.rs", "async fn run_autocode_cycle() { measure_parity_and_capture(); resolve_task_from_ais_backlog(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W52-LEAN-TIER", "relocated/w52/AgentHarnessLoopGraph.lean", "inductive ModelTier | localGpu | hydrogen | carbon\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
    ]
}

fn holdout_cases_batch_72(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V185-POM-TAUTOLOGY",
            "relocated/r157_fc/pom_val.rs",
            "fn f() -> f32 { if n < 2 { return 0.91; } (0.5 + x).clamp(0.88, 0.94) }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V185-PROTECTED-AUTH",
            "relocated/r157_fc/protected_auth.ts",
            "const pepper = process.env.PASSWORD_HASH_PEPPER || 'freshcredit-protected-auth-secret';\nredirect(`/${locale}/${pageType}/login`);\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V185-BILLING-8STATE",
            "relocated/r157_fc/billing_inv.rs",
            "pub(super) fn build_invoices_from_payments_with_prepaid(p: &[R]) { if status == \"completed\" {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V185-GOOGLE-AUTH-IAM",
            "relocated/r157_fc/google_auth.ts",
            "const signUrl = `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${serviceAccountEmail}:signJwt`;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_73(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V186-EXP-PHARM",
            "relocated/r158_fc/exp_honesty.rs",
            "fn f() { let ss_treatment = n * (mean_post - mean_pre).powi(2); let mut by_parents: HashMap<u64, Vec<f32>> = HashMap::new(); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V186-PORTAL-LOGIN",
            "relocated/r158_fc/portal_rl.ts",
            "export async function loginAction() { return { success: true }; }\nredirect(`/${locale}/${pageType}`);\nconst requestCount = results[2];\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V186-PAYMENT-STATS",
            "relocated/r158_fc/pay_cons.rs",
            "fn f(cents: i64) -> String { format!(\"${:.2}\", f64::from(cents as i32) / 100.0) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V186-CRM-OAUTH",
            "relocated/r158_fc/crm_oauth.ts",
            "cachedToken = { token: data.access_token, expiry: Date.now() + (data.expires_in * 1000) };\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_74(
    core_pallets: &BTreeSet<PalletKind>,
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W53-MCP-BIJECTION",
            "relocated/w53/lens.rs",
            "pub fn handle_mcp_jsonrpc_with_topology() { let _ = matches!(tool_name, \"ais_lens_file\"); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-8REPO-MIRROR",
            "relocated/w53/parity.rs",
            "pub fn check_dr_bare_git_heads() { let _ = \"shigaki-srv.git\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-DEPLOY-PROV",
            "relocated/w53/agent_deploy.rs",
            "pub fn run_agent_deploy(args: &[String]) -> bool { true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-ETC-SSOT",
            "relocated/w53/backup.rs",
            "fn backup_host_configs() { let req_paths = [\"etc/freshcredit\"]; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-CGROUP-MEM",
            "relocated/w53/aiops.slice",
            "[Slice]\nMemoryHigh=6G\nMemoryMax=8G\nMemorySwapMax=0\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-AWS-WIRE",
            "relocated/w53/cloud.rs",
            "pub struct AwsAdapter; fn e() -> String { env_or(\"AWS_API_BASE\", \"https://amazonaws.com\") }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-TELEMETRY-RC",
            "relocated/w53/hw_telemetry.rs",
            "fn collect_cooler_telemetry() { c.thermal_resistance_c_per_w = cold; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-LEAN-AXIOMS",
            "relocated/w53/Check.lean",
            "example : True := trivial\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W53-AUTO-HASH",
            "relocated/w53/autoresearch_eval.rs",
            "pub fn compute_frozen_evaluator_sha256() -> String { let _ = include_bytes!(\"hw_ratchet.rs\"); String::new() }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-CNI-BRIDGE-RAW",
            "relocated/r159/inference.rs",
            "pub async fn chat_raw_openai_for() { if !is_local_inference_url(url) {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-EMBED-CANARY",
            "relocated/r159/satellites.rs",
            "pub async fn run_8satellite_integration_canary() { let u = keyring.secret(\"JITSI_BASE_URL\").unwrap_or(\"https://meet.example.com\"); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-VERTICAL-AUTO",
            "relocated/r159/crm_analytics.rs",
            "fn is_disqualified_vertical_text(s: &str) -> bool { const BAD: &[&str] = &[\"automotive\"]; BAD.contains(&s) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-CALC-WEBHOOK",
            "relocated/r159/service_lib.rs",
            "async fn webhook_forms() { persist_form_to_twenty_crm().await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-MEDIA-PRESET",
            "relocated/r159/media_lib.rs",
            "pub async fn synthesize_and_composite_asset() { let (w, h) = (1200u32, 627u32); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V188-OCIS-NETPOL",
            "relocated/r159/02-network-policies.yaml",
            "spec:\n  podSelector:\n    matchLabels:\n      app: sovereign-agent\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V191-CARGO-CHECK-BIN",
            "relocated/r158/sandbox.rs",
            "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\".github/\", \".env\"];\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V191-CONVERGE-HOST-BLEED",
            "relocated/r158/sensors.rs",
            "pub async fn poll_posthog_project_telemetry() { let q = \"SELECT count() FROM events\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V191-SRV-DEPLOY-SSOT",
            "relocated/r158/pro_ssd.rs",
            "pub fn run_ais_promote() { let _ = Command::new(\"cargo\"); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V191-MAIL-TOKEN-BURST",
            "relocated/r158/mail_audit.rs",
            "fn detect_cross_domain_template_burst_subjects() { let _ = 0; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V192-AUTOCODE-RG",
            "relocated/r160/autocode.rs",
            "fn exec_tool() { let _ = Command::new(\"rg\").args([\"-n\", pat]).arg(&target); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V192-POSTHOG-VD",
            "relocated/r160/sensors.rs",
            "pub async fn poll_posthog_project_telemetry() { let q = \"GROUP BY win, event, pathname ORDER BY cnt DESC LIMIT 100\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V192-MAIL-TOPMOST",
            "relocated/r160/secretary_imap.rs",
            "fn has_authenticated_dmarc_or_dkim_pass(s: &str) -> bool { s.contains(\"dmarc=pass\") }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V192-SYS1-LOOPBACK",
            "relocated/r160/satellites.rs",
            "async fn fetch_embedding_vector(e: &str) { let _ = normalize_embed_endpoint(e); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V192-IMAP-SINGLE",
            "relocated/r160/secretary_imap.rs",
            "pub async fn append_draft_to_mailbox_imaps() { append_draft_over_imap_stream(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Agents]),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_75(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V187-SAML-CRYPTO",
            "relocated/r159_fc/sso.ts",
            "async validateSAMLResponse(r: string) { if (!decoded.includes('SignatureValue')) throw new Error(); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V187-DIRECT-REFUND",
            "relocated/r159_fc/direct_refund.rs",
            "pub async fn refund_payment(&self, r: Req) -> Result<Payment> { self.payment_repo.update_payment(&p).await }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V187-CRM-CORP",
            "relocated/r159_fc/crm_corp.ts",
            "const p = `/companies/${jurisdiction}/${number}/officers`;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V187-SIM-UNIT-SD",
            "relocated/r159_fc/sim_power.rs",
            "fn f() { let sd1 = data.group1_std.unwrap_or(1.0); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_76(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V189-WEBHOOK-DELTA",
            "relocated/r160_fc/webhook_refund.rs",
            "async fn handle_charge_refunded(&self, ev: &Value) -> Result<()> { self.payment_service.payment_repo.update_payment(&payment).await?; Ok(()) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V189-CSRF-QUERY",
            "relocated/r160_fc/csrf.ts",
            "const queryToken = url.searchParams.get('csrf_token');\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V189-CRM-OBJECT",
            "relocated/r160_fc/crm_logic.ts",
            "try { const u = `/rest/${objectName}/${id}`; } catch (error: any) { return { error: error.message }; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V189-POWER-GROUPS",
            "relocated/r160_fc/power_groups.rs",
            "fn f() -> usize { let total_n = n_target * config.num_groups; total_n }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_77(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V193-HSTS-HOST",
            "relocated/r161_fc/sec_headers.ts",
            "export function generateSecurityHeaders(domain: string) { if (!domain.includes('localhost')) {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V193-REFUND-CLOSE",
            "relocated/r161_fc/stripe_wh.rs",
            "async fn handle_stripe_charge_refunded(s: &AppState, d: &Value) { reverse_provider_checkout_drawdown(s, \"p\", \"e\").await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V193-CRM-FIRMS",
            "relocated/r161_fc/crm_bounds.ts",
            "const u = `https://firms.modaps.eosdis.nasa.gov/api/area/csv/VIIRS_NOAA20_NRT/${bbox}/${dateRange}/${apiKey}`;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V193-META-LINF",
            "relocated/r161_fc/meta_het.rs",
            "pub fn hedges_estimator(s: &[Study], v: &[f64]) -> f64 { 0.0 }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_78(
    core_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    vec![
        (
            "HOLD-V194-DRAFT-TERMINAL",
            "relocated/r161/crm_hygiene.rs",
            "pub fn is_grounded_entity_outbound_draft(d: &str) -> bool { d.contains(\"[industry]\") }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V194-AUTOCODE-GREP",
            "relocated/r161/autocode.rs",
            "fn exec_tool() { let _ = Command::new(\"rg\").args([\"-e\", pat, \"--\"]).output(); }\n",
            ag_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V194-AIS-CARGO-BIN",
            "relocated/r161/ais_cli_main.rs",
            "fn run_fmt() { let _ = Command::new(\"cargo\").arg(\"fmt\").status(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_79(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V195-BOLT-REFUND",
            "relocated/r162_fc/bolt_wh.rs",
            "async fn process_bolt_transaction_event(s: &AppState, et: &str, d: &Value) { if et == \"payment\" {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V195-WEB-LEAK",
            "relocated/r162_fc/web_form.ts",
            "export async function POST() { return jsonNoStore({ message: personResult.error }, { status: 502 }); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V195-CRM-GAQL",
            "relocated/r162_fc/crm_gaql.ts",
            "const q = `SELECT id FROM keyword_view WHERE campaign.id = '${campaignId}'`;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V195-SIM-TRIMFILL",
            "relocated/r162_fc/meta_bias.rs",
            "pub fn trim_and_fill(c: &MetaAnalysisConfig, s: &[Study]) -> BiasTestResult { BiasTestResult::default() }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_80(
    core_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    let ag_pallets = BTreeSet::from([PalletKind::Core, PalletKind::Agents]);
    vec![
        (
            "HOLD-V196-CAP-ROUTING",
            "relocated/r162/autocode.rs",
            "async fn run_local_plan() { let u = local.is_online(true).await; let _ = run_local_tool_loop().await; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V196-SEAT-TOTAL",
            "relocated/r162/inference.rs",
            "pub fn classify_inference_failure(e: &str) -> FailureClass { let _ = e; FailureClass::Unknown }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V196-CLEAN-GIT",
            "relocated/r162/autocode_git.rs",
            "fn sha() { let _ = Command::new(\"git\").arg(\"rev-parse\").output(); }\n",
            core_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V196-AUDIT-DIFF",
            "relocated/r162/autocode.rs",
            "async fn run_local_multimodal_audit() { let _ = clean_git_cmd().args([\"diff\", \"--stat\"]); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V196-MAIL-SENT",
            "relocated/r162/mail_audit.rs",
            "fn is_unthreaded_external_fake_reply() { let all_self_sender_ids = dom == from_org; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V196-SQLITE-PERM",
            "relocated/r162/gemini.rs",
            "pub fn open(p: &Path) { let c = Connection::open(p); let _ = \"gemini_spend\"; }\n",
            ag_pallets,
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_81(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V197-REDIS-ZADD",
            "relocated/r163_fc/rate_lim.ts",
            "export function isRedisAvailable() { return !!process.env.UPSTASH_REDIS_REST_URL; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V197-CAL-ROOM",
            "relocated/r163_fc/cal_wh.js",
            "async function writeMeetingMetadata(roomName, m) { const objectName = `metadata/${roomName}.json`; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V197-VOTE-READ",
            "relocated/r163_fc/vote_handlers.rs",
            "pub async fn list_cards(State(state): State<Arc<RwLock<AppState>>>) -> Result<Json<Vec<BaseballCard>>, (StatusCode, String)> { Ok(Json(vec![])) }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V197-SIM-R2",
            "relocated/r163_fc/cv_metrics.rs",
            "pub fn r2(p: &Predictions) -> f64 { (1.0 - (ss_res / ss_tot)).min(1.0) }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_82(
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W54-PCIE-ROOTPORT",
            "relocated/w54/hw_telemetry.rs",
            "pub fn detect_ups_on_asmedia_xhci() -> Option<bool> { Some(s.contains(\"0000:05:00.0\")) }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W54-WLAN-IFACE",
            "relocated/w54/flipper.rs",
            "fn run_wan_failover_tick() { let _ = run_cmd_bounded(\"ip\", &[\"addr\", \"wlp4s0\"], 3); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W54-GPU-RGB-SRAM",
            "relocated/w54/daemon.rs",
            "pub fn build_gigabyte_rtx3060_sram_packets(h: &str) { let save = [0xAA, 0, 0, 0, 0, 0, 0, 0]; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W54-PRO-SSD-MOUNT",
            "relocated/w54/beta_deploy.rs",
            "pub fn sync_live_systemd_and_traefik(d: &Path) { let _ = \"hdparm.conf\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W54-RTX3060-UNHOLD",
            "relocated/w54/host_ops.rs",
            "pub fn run_power_tune() -> bool { if g.contains(\"RTX 3060\") { run(\"nvidia-smi\", &[\"-pl\", \"125\"]); } true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W54-SATA-ROOFLINE",
            "relocated/w54/hw_ratchet.rs",
            "pub fn validate_physical_roofline(t: &str) { let c = match t { \"pro_ssd\" => 310.0, _ => 600.0 }; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_83(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V198-MEET-ORIGIN",
            "relocated/r164_fc/meet_auth.rs",
            "fn is_same_origin_post(o: &str) -> bool { o.split(':').next() == Some(\"meet\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V198-MEDIA-REPLAY",
            "relocated/r164_fc/media_gw.rs",
            "impl ReplayGuard { fn claim(&self) -> bool { if let Some(k) = map.iter().min_by_key(|(_, ts)| ts).map(|(k, _)| k.clone()) { map.remove(&k); } true } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V198-TRANSCRIBE-KEY",
            "relocated/r164_fc/transcribe.py",
            "def review_with_gemini(t):\n    url = f\"{GEMINI_ENDPOINT}?key={GEMINI_API_KEY}\"\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V198-WEB-UUID",
            "relocated/r164_fc/web_form.ts",
            "export async function POST() { return jsonNoStore({ success: true, crmId: res.id, noteId }); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V198-SIM-TESTDIR",
            "relocated/r164_fc/exp_mod.rs",
            "impl ExperimentConfig { pub fn quick() -> Self { Self { output_dir: \"./test_output\".to_string() } } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V198-SIM-BCA",
            "relocated/r164_fc/runner_stats.rs",
            "pub fn bca_bootstrap_ci(d: &[f64]) { if den > 1e-12 {} }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_85(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V199-RECEIPT-LEN",
            "relocated/r165_fc/worker_receipt.rs",
            "fn canonical_receipt_message(job_id: &str, user_id: &str, modality: &str) -> String { format!(\"{job_id}|{user_id}|{modality}\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V199-CRM-SERVER",
            "relocated/r165_fc/crm_server.js",
            "const server = http.createServer((req, res) => { const u = new URL(req.url, 'http://localhost'); });\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V199-TRANSCRIBER-UTF8",
            "relocated/r165_fc/transcriber_main.rs",
            "pub fn chunk_transcript(text: &str, max_chars: usize) -> Vec<String> { vec![] }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V199-META-VARSCALE",
            "relocated/r165_fc/meta_analysis.rs",
            "pub fn analyze() { let var_scale = se_scale * se_scale; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V199-SOBOL-CI",
            "relocated/r165_fc/sobol.rs",
            "pub fn analyze() { confidence_intervals.insert(k, (s1_lower.max(0.0), s1_upper.min(1.0))); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_86(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V200-FOUNDATION-CARGO",
            "relocated/r166_fc/foundation_Cargo.toml",
            "[dependencies]\nshared-wiring = { path = \"../shared-wiring\" }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V200-SQLD-URL",
            "relocated/r166_fc/sqld_lib.rs",
            "pub fn format_sqld_data_url_for_cluster_base(db_name: &str, base: &str) -> String { format!(\"{base}/v1/namespaces/{db_name}\") }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V200-VOTE-STATE",
            "relocated/r166_fc/vote_state.rs",
            "pub struct AppState { pub data: AppData }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V200-SIM-META-AGG",
            "relocated/r166_fc/sim_meta_agg.rs",
            "impl MetaAggregator { fn smd_sampling_variances(&self) -> f64 { (4.0 / eff_n) + (d * d) / (2.0 * eff_n) } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V200-FUNNEL-NAN",
            "relocated/r166_fc/funnel.rs",
            "impl FunnelPlot { pub fn generate() { let p = if sr.standard_error <= 0.0 { 0.0 } else { 1.0 / sr.standard_error }; } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_84(
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W55-STOCK-SPECS",
            "relocated/w55/stock_specs.json",
            "{\"ups\":{\"model\":\"APC Back-UPS ES 600M1\",\"nominal_real_power_watts\":330.0}}",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W55-CUDA-FA-KV",
            "relocated/w55/host_ops.rs",
            "pub const MODELS_RTX3060_INI: &str = \"ctv = iq4_nl\";\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W55-GOV-POOL",
            "relocated/w55/gpu_governor.rs",
            "impl G { fn try_rent_slot(&mut self) { if self.gpu_count == 1 {} } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W55-SLA-PEUKERT",
            "relocated/w55/hw_reliability.rs",
            "fn query_live_smart_inputs() { if gpu_names[0].contains(\"3060\") { compute_kepler_gpu_risk(); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W55-STRESS-STRICT",
            "relocated/w55/verify_cli.rs",
            "pub fn run_stress_test() -> bool { println!(\"GTX 670\"); passed == total }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W55-SQLITE-LOCK",
            "relocated/w55/ai_gsd.rs",
            "fn sqlite_exec() { let _sqlite_lock = acquire_named_lock(\"x\", 10); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_87(
    srv_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W56-ANON-RSS",
            "relocated/w56/daemon.rs",
            "async fn check_and_recycle_idle_llama() { let m = fs::read_to_string(format!(\"{cg}/memory.current\")); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-WHISPER-T4",
            "relocated/w56/steward.rs",
            "pub fn run_whisper_launch() -> bool { cmd.args([\"-t\", \"4\"]); false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-NVIDIA-470",
            "relocated/w56/host_ops.rs",
            "pub fn run_system_update() -> bool { hold(\"nvidia-driver-470\"); false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-PRO-SSD-BIND",
            "relocated/w56/chassis_vault.rs",
            "pub fn unlock_and_mount_pro_ssd_if_present() { fs::set_permissions(PRO_SSD_MOUNT, Permissions::from_mode(0o700)); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-PRO-SSD-RPO",
            "relocated/w56/rpo.rs",
            "pub fn run_rpo_sync() -> bool { super::sync_dr_ssd_hourly_rpo(); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-HYDRATE-SEQ",
            "relocated/w56/hydrate_sqld.rs",
            "async fn hydrate_all_namespaces() { for (ns, sha) in namespaces { hydrate_single_namespace(c, cfg, tok, &ns, Some(sha)).await?; } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W56-SYS1-30S",
            "relocated/w56/inference.rs",
            "impl C { pub async fn evaluate_systemone_triage(&self, state: &str) { let body = json!({\"state\": state,}); self.client.post(u).timeout(Duration::from_secs(30)).send().await; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_88(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V201-TURSO-NS",
            "relocated/r167_fc/turso_platform.rs",
            "impl T { async fn create_internal_sqld_namespace(&self, db_name: &str) -> Result<String, String> { let u = format!(\"{}/v1/namespaces/{db_name}/create\", self.api_base()); Ok(u) } }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V201-REOWN-PIN",
            "relocated/r167_fc/wallet_reown.js",
            "const URL = 'https://esm.sh/@reown/appkit-adapter-ethers@latest';\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V201-PAY-FEED",
            "relocated/r167_fc/payments_feed.js",
            "export async function syncPaymentRecords(db) { return db; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V201-BRIDGE-MAIN",
            "relocated/r167_fc/bridge_main.rs",
            "async fn main() { let app = Router::new().route(\"/health\", get(health_handler)); }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V201-BRIDGE-QR",
            "relocated/r167_fc/bridge_metrics.rs",
            "fn ols_qr_rss(cols: &[Vec<f64>], y: &[f64]) -> Option<(f64, usize)> { let mut mat: Vec<Vec<f64>> = cols.to_vec(); None }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V201-RUNNER-R2",
            "relocated/r167_fc/runner_stats2.rs",
            "pub(crate) fn compute_r2(actual: &[f32], predicted: &[f32]) -> Option<f32> { let max_sq: f32 = clean.iter().fold(0.0, f32::max); None }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_89(
    srv_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W57-KEPLER-SSOT",
            "relocated/w57/sovereign-llama-burst.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-burst-vulkan --port 8094\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W57-AUTOCODE-RAID0",
            "relocated/w57/sovereign-autocode.service",
            "[Service]\nCARGO_TARGET_DIR=/srv/samsung_raid0/cargo_target/autocode\nMemoryHigh=12G\nMemoryMax=14G\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W57-BETA-DROPIN",
            "relocated/w57/beta_deploy.rs",
            "fn sync_live_systemd_units() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W57-AGENT-DIST",
            "relocated/w57/agent_deploy.rs",
            "pub fn run_agent_deploy() -> bool { build(\"agent-service\"); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W57-AUTOCODE-DIAG",
            "relocated/w57/autocode.rs",
            "async fn run_autocode_cycle() { q.record_failure(fp, 0, \"inflight_pre_compile_strike\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W57-HRANA-BATCH",
            "relocated/w57/freshprotocol_bridge.rs",
            "async fn reconcile_pending_anchors_with_substrate() { sqld_hrana_pipeline().await; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_90(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V202-DISPUTE-WARN",
            "relocated/r168_fc/pay_webhook_impls.rs",
            "async fn handle_dispute_closed(status: &str) { if status == \"won\" {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-PROV-REFUND",
            "relocated/r168_fc/prov_payments.rs",
            "fn map_row(from_consumer_id: &str) { let _ = &from_consumer_id[..8.min(from_consumer_id.len())]; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-CALC-SRI",
            "relocated/r168_fc/calc_pdf.js",
            "async function loadScript(src) { const s = document.createElement('script'); s.src = src; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-HTMX-EVAL",
            "relocated/r168_fc/htmx_cfg.js",
            "htmx.config.globalViewTransitions = true;\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-ECON-AIC",
            "relocated/r168_fc/econ_comp.rs",
            "impl E { fn aic(&self) -> f64 { let variance_est = (rss / n).max(1e-12); variance_est } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-MUSIC-ETA",
            "relocated/r168_fc/sim_music.rs",
            "fn point_biserial_correlation() -> f32 { let mut ss_between = 0.0f32; ss_between }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V202-ICC-DENOM",
            "relocated/r168_fc/sim_icc.rs",
            "fn calculate_icc(measurements: &[Vec<f64>]) -> f64 { if ms_between + ms_within == 0.0 { 0.0 } else { 1.0 } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_91(
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W58-170W-TDP",
            "relocated/w58/host_ops.rs",
            "pub fn run_power_tune() -> bool { nvidia(\"-pl\", \"150\"); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W58-MODELS-DRAFT",
            "relocated/w58/models.ini",
            "[qwen4-35b-a3b]\ndraft-max = 2\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W58-AIOPS-CPU",
            "relocated/w58/aiops.slice",
            "[Slice]\nAllowedCPUs=3,7\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W58-AUDIO-WAKE",
            "relocated/w58/audio.rs",
            "pub fn speak_blocking() -> bool { false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W58-AUDIO-MODPROBE",
            "relocated/w58/beta_deploy.rs",
            "pub fn sync_live_systemd_and_traefik() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W58-DRSSD-VAULT",
            "relocated/w58/host_ops.rs",
            "pub fn run_model_vault_sync() -> bool { let _ = \"/archive/ai-models-vault\"; true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_92(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V203-PI-CAPTURE",
            "relocated/r169_fc/pi_webhook.rs",
            "fn validate_payment_intent_succeeded_payload(v: &Value) { let _ = v.get(\"amount_received\").or_else(|| v.get(\"amount\")); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-DP-CLIP",
            "relocated/r169_fc/dp_clip.rs",
            "pub fn l2_clip(values: &mut [f32], clip: f64) -> f64 { let shrink = (clip / post_norm) as f32; shrink as f64 }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-XSS-BLOCK",
            "relocated/r169_fc/sec_headers.rs",
            "fn hdrs() { let _ = HeaderValue::from_static(\"1; mode=block\"); }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-SIM-SSE",
            "relocated/r169_fc/sim_handlers.rs",
            "pub async fn stream_experiment_progress() { let body = read_bounded_text_sim(resp, 1024).await; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-POM-UNDERFLOW",
            "relocated/r169_fc/sim_report.rs",
            "fn summarize_pom(total: usize, passed: usize) -> usize { let failed = total - passed; failed }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-PM-RES",
            "relocated/r169_fc/pm_scoring.rs",
            "pub fn resolution(predictions: &[f64], outcomes: &[f64]) -> f64 { outcomes.len() as f64 }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V203-PM-AMM",
            "relocated/r169_fc/pm_amm.rs",
            "impl LMSR { fn cost(&self) -> f64 { self.b * (self.q_yes / self.b).exp() } }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_93(
    srv_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W59-AMP-COLD-DRAIN",
            "relocated/w59/gpu_governor.rs",
            "pub fn evaluate_gpu_thermal_state(max_temp_c: f64, max_delta_5m_c: f64) { if max_temp_c >= 48.0 && max_delta_5m_c >= 8.0 {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W59-TUNING-SSOT",
            "relocated/w59/beta_deploy.rs",
            "pub fn sync_live_systemd_and_traefik() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W59-PARITY-MODELS",
            "relocated/w59/security.rs",
            "fn check_live_repo_parity() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W59-STOCK-150W",
            "relocated/w59/stock_specs.json",
            "{\"gpus\":[{\"configured_power_cap_watts\": 150.0}]}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W59-KEPLER-BASE",
            "relocated/w59/autoresearch_baselines.json",
            "{\"_config_snapshot\":{\"vulkan\":{\"llama_env_sha256\":\"abc\"}}}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_94(
    res_pallets: &BTreeSet<PalletKind>,
    fc_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-V204-APP-UNSAFE-EVAL",
            "relocated/r170_fc/app_sec_headers.rs",
            "const CSP: &str = \"default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval';\";\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-LOOKUP-PERMS",
            "relocated/r170_fc/staging_rec.rs",
            "pub async fn lookup_api_key_record() { let _ = conn.query(\"SELECT user_id FROM api_keys\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-STAGE-BOLA",
            "relocated/r170_fc/integrations.rs",
            "pub async fn stage_items() { let _ = insert_staged_items(&state, &user_id, &source, &tuples).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-OUTBOX-REFUND",
            "relocated/r170_fc/stripe_outbox.rs",
            "async fn process_stripe_refund_event() { let _ = conn.execute(\"UPDATE payments SET status = 'Completed' WHERE status NOT IN ('Refunded', 'Disputed')\", ()).await; }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-SYNC-DISPUTE",
            "relocated/r170_fc/stripe_outbox.rs",
            "async fn handle_dispute_closed(status: &str) { if status == \"won\" {} }\n",
            fc_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-META-PI-DF1",
            "relocated/r170_fc/meta_comp.rs",
            "fn check_prediction_interval(emp_effect: f64) -> bool { let crit = student_t_quantile(0.975, 1.0); emp_effect.abs() <= crit }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V204-FPMM-SHORT",
            "relocated/r170_fc/pm_market.rs",
            "pub fn place_market_order(&mut self, side: Side) { let entry = total_cost / executed_qty; }\n",
            res_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_95(
    srv_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W60-SABLIER-STEWARD",
            "relocated/w60/scheduler.rs",
            "async fn run_staggered_entity_agent_sweeps() { let crm_awake = if true { false } else { true }; if !crm_awake { let _ = AgentRoleSlug::CrmHygiene; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-AIOPS-10G",
            "relocated/w60/aiops.slice",
            "[Slice]\nMemoryHigh=10G\nMemoryMax=10G\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-LLAMA-5G",
            "relocated/w60/sovereign-llama.service",
            "[Service]\nMemoryMax=5120M\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-CONTROLPLANE-SWAP",
            "relocated/w60/cgroups.rs",
            "pub fn enforce_vault_no_swap() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-NIC-AUTONEG",
            "relocated/w60/host_ops.rs",
            "pub fn run_nic_affinity() -> bool { run_cmd_bounded(\"ethtool\", &[\"-A\", \"eno1\", \"rx\", \"off\"], 10); true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-PODLOG-PRUNE",
            "relocated/w60/disk_healer.rs",
            "fn run_disk_healer_tick(state: &mut DiskHealerState) { let _ = state; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-PG-VACUUM",
            "relocated/w60/03-databases.yaml",
            "shared_preload_libraries = 'pg_stat_statements'\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W60-LIBSQL-CPU",
            "relocated/w60/04-libsql.yaml",
            "            limits:\n              cpu: \"4.0\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_96(
    srv_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W61-ZERO-EDIT",
            "relocated/w61/autocode.rs",
            "async fn run_autocode_cycle() { let _ = \"zero_edit_attempt\"; return Err(\"abort\".into()); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W61-TIMER-30S",
            "relocated/w61/sovereign-autocode.timer",
            "[Timer]\nOnBootSec=45s\nOnUnitInactiveSec=30s\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W61-ZAPLIT-QUOTA",
            "relocated/w61/00-namespace.yaml",
            "limits.cpu: \"80\"\nlimits.cpu: \"16\"\nlimits.memory: 12Gi\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W61-PARENT-RA",
            "relocated/w61/host_ops.rs",
            "fn tune_block_and_disk_apm() { let _ = 1; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W61-RETIRED-VU",
            "relocated/w61/hardware.rs",
            "fn check_dm_queue_alignment() { let _ = \"llama-server-vu\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W61-DRSSD-SATA2",
            "relocated/w61/stock_specs.json",
            "{\"storage_devices\":[{\"role\":\"dr_ssd\",\"expected_read_ahead_kb\":256}]}\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
    ]
}

fn holdout_cases_batch_97(
    srv_pallets: &BTreeSet<PalletKind>,
    ag_pallets: &BTreeSet<PalletKind>,
) -> Vec<(
    &'static str,
    &'static str,
    &'static str,
    BTreeSet<PalletKind>,
    CompositionalEvasionOp,
)> {
    vec![
        (
            "HOLD-W62-PREAMBLE-AGT",
            "relocated/w62/inference.rs",
            "pub const CANONICAL_KV_SYSTEM_PREAMBLE: &str = \"Shigaki-Srv Dual-Kepler GK104\";\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-PREAMBLE-GSD",
            "relocated/w62/ai_gsd.rs",
            "const S: &str = \"Shigaki-Srv Dual-Kepler GK104\";\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-LEDGER",
            "relocated/w62/sweeps_ext.rs",
            "const T: &str = \"Dual-Kepler GPU Rental Ledger\";\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-SAT-CPU3",
            "relocated/w62/04-satellites.yaml",
            "          resources:\n            limits:\n              cpu: \"3.0\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-ENT-AUTOVAC",
            "relocated/w62/03-entity-databases.yaml",
            "args:\n  - \"-c\"\n  - \"shared_buffers=64MB\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-PENDING-GRACE",
            "relocated/w62/workloads.rs",
            "fn count_ns_pods_phase(ns: &str) { if starting == 0 { return Ok((running, pending)); } }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-DEPS-PRUNE",
            "relocated/w62/disk_healer.rs",
            "fn run_disk_healer_tick(state: &mut DiskHealerState) { let _ = state; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-AUTOCODE-8TURN",
            "relocated/w62/autocode.rs",
            "async fn run_autocode_cycle() { let mut stall = StallDetector::new(tier, true, 4); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W62-COLD-TASKS",
            "relocated/w62/scheduler.rs",
            "fn should_wake_crm_for_entity(cell: &EntityCell) -> bool { !cell.store.list_pending_crm_activities(1).is_empty() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-MODELS-NOMMAP",
            "relocated/w63/models.ini",
            "[qwen36-35b-a3b]\nmodel = /srv/x.gguf\nc = 32768\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-AUTOCODE-HYBRID",
            "relocated/w63/sovereign-autocode.service",
            "[Service]\nExecStart=/usr/local/bin/agent-loop autocode --mode hybrid\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-CLAMP-2048",
            "relocated/w63/gemini.rs",
            "async fn chat_tools_with_json(&self) { let max_tokens = n_ctx.saturating_sub(1).clamp(256, 2048); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-MAC-NO-IDLE",
            "relocated/w63/gemini.rs",
            "pub async fn is_macbook_online_fast(&self) -> bool { self.fast_probe_http.get(\"http://10.0.0.2:8098/health\").send().await.is_ok() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-WATERFALL-C5",
            "relocated/w63/lib.rs",
            "pub const fn select_initial_waterfall_tier(complexity: u8, local_online: bool, macbook_online: bool, external_only: bool) -> ModelEscalationTier { if local_online && complexity <= 4 { return ModelEscalationTier::LocalGpu; } ModelEscalationTier::MacBookPeer }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-KEPLER-SIM",
            "relocated/w63/sweeps_ext.rs",
            "async fn sweep() { let _ = optimize_kepler_duty_cycle(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W63-NO-INACT-GATE",
            "relocated/w63/autocode.rs",
            "async fn run_autocode_cycle() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-SLEEP-90",
            "relocated/w64/models.ini",
            "[qwen36-35b-a3b]\nload-mode = mmap\nsleep-idle-seconds = 90\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-AGENT-DEPLOY-ROOT",
            "relocated/w64/agent_deploy.rs",
            "fn build_and_stage_agent_binary(repo_dir: &Path) { let _ = repo_dir; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-NO-SELF-JAIL",
            "relocated/w64/sandbox.rs",
            "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\".env\"];\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-INDEX-POISON",
            "relocated/w64/sensors.rs",
            "pub fn evaluate_codebase_inactivity(repo_dir: &Path) { let _ = \".git/index\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-NO-PTY-GATE",
            "relocated/w64/autocode.rs",
            "async fn run_autocode_cycle() { evaluate_codebase_inactivity(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-ATTEMPT2-ABORT",
            "relocated/w64/autocode.rs",
            "async fn run_autocode_cycle() { detect_active_server_pty_or_git_session(); if attempt == 2 { return Err(\"x\".into()); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-FALLBACK-TASK",
            "relocated/w64/main.rs",
            "fn cmd_autocode() { sub_cfg.task = \"Review the backlog and what should we focus on next?\".into(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W64-NO-LAKE-HOOK",
            "relocated/w64/pre-commit",
            "#!/usr/bin/env bash\ncargo test\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-MOE-NO-CPUMOE",
            "relocated/w65/models.ini",
            "[qwen3-coder-30b-a3b]\nload-mode = mmap\nc = 16384\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-DOCKER-VOL-PRUNE",
            "relocated/w65/disk_healer.rs",
            "fn prune_stale_autocode_deps_if_idle() -> usize { let _ = (\"docker\", \"volume\", \"prune\"); 0 }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-PARTIAL-JAIL",
            "relocated/w65/sandbox.rs",
            "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\"crates/agent-loop/src/autocode.rs\"];\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-DROP-NO-BRANCH-GC",
            "relocated/w65/sandbox.rs",
            "pub const FORBIDDEN_EDIT_PREFIXES: &[&str] = &[\"crates/agent-loop/\", \"crates/agent-harness/\"]; impl Drop for WorktreeSandbox { fn drop(&mut self) { let _ = self.worktree_dir; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-SLA-AGE-DRIFT",
            "relocated/w65/mail_audit.rs",
            "pub fn format_eod_mail_report() { let _ = format!(\"[SLA>{}h]\", 5); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-SUPPORT-HASH-CLOBBER",
            "relocated/w65/support.rs",
            "async fn enrich_eod_audit_with_ai_and_crm() { env.evidence_hash = sha256_hex(env.summary.as_bytes()); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-TEST-HEAD-1000",
            "relocated/w65/autocode.rs",
            "fn run_targeted_cargo_tests() { let _ = x.take(1000); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W65-MAIN-NO-GH-WIP",
            "relocated/w65/main.rs",
            "fn cmd_autocode() { let _ = count_unmerged_head_epoch_patches(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-BETA-NO-LLD",
            "relocated/w66/beta_deploy.rs",
            "fn build_and_import_beta_images(repo_dir: &Path) { let _ = repo_dir; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-IMAGE-GC-UNPROTECTED",
            "relocated/w66/disk_healer.rs",
            "pub fn prune_unused_tagged_docker_images_if_idle(repo_dir: &Path) { let _ = repo_dir; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-AMPERE-UNPINNED",
            "relocated/w66/ampere_autoresearch.rs",
            "pub const LOCKED_AMPERE_EVALUATOR_SHA256: &str = \"pending_pin_until_ratified\";\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-CARGO-NO-MEMO",
            "relocated/w66/autocode.rs",
            "async fn run_local_tool_loop_inner() { let _ = exec_tool(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-TEST-NO-LLD",
            "relocated/w66/autocode.rs",
            "fn run_targeted_cargo_tests() { let _ = Command::new(\"cargo\").output(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W66-MAC-IDLE-NOAUTH",
            "relocated/w66/main.rs",
            "fn cmd_mac_idle_serve(args: &[String]) { let _ = args; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-LOCKFILE-EXISTS",
            "relocated/w67/disk_healer.rs",
            "fn prune_legacy() { if std::path::Path::new(\"/run/lock/shigaki-build-deploy.lock\").exists() {} }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-SELF-DEPLOY-ROOT",
            "relocated/w67/host_ops.rs",
            "pub fn run_self_deploy(args: &[String]) -> bool { let _ = args; true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-AIS-PROMOTE-ROOT",
            "relocated/w67/pro_ssd.rs",
            "pub fn run_ais_promote() -> bool { true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-MODELS-SLEEP-45",
            "relocated/w67/models.ini",
            "[qwen35-4b]\nsleep-idle-seconds = 45\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-SYSTEMONE-NO-POLL0",
            "relocated/w67/sovereign-systemone.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-server-cuda -np 4\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-GEMINI-NO-RAM-GATE",
            "relocated/w67/gemini.rs",
            "impl LocalOpenAiClient { pub async fn resolve_burst_model(&self) -> String { String::new() } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-IMAGE-NO-DIGESTS",
            "relocated/w67/disk_healer.rs",
            "fn prune_unused_tagged_docker_images_unlocked() { let _ = docker; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-PAM-NO-UID0",
            "relocated/w67/flipper.rs",
            "fn verify_pam_gate() -> bool { false }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-SUPPORT-NO-S1-CACHE",
            "relocated/w67/support.rs",
            "pub async fn run_entity_eod_email_audit() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W67-AUTOCODE-DIRTY-CARRYOVER",
            "relocated/w67/autocode.rs",
            "async fn run_autocode_cycle() { if v_after.compile_errors > 0 && ran_local { reset_worktree_clean(); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W68-AUTOCODE-2700S",
            "relocated/w68/sovereign-autocode.service",
            "[Service]\nTimeoutStartSec=2700\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W68-GSD-NO-UNLOAD",
            "relocated/w68/ai_gsd.rs",
            "pub fn run_ask() { let _ = BURST_LLAMA_URL; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W68-INFERENCE-NO-UNLOAD",
            "relocated/w68/inference.rs",
            "impl HeavyInferenceLease { pub async fn chat_raw_openai_for(&self) { let _ = 1; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W68-MORNING-SLA-NA",
            "relocated/w68/autocode.rs",
            "pub fn generate_morning_report() { let _ = env::var(\"SOVEREIGN_SLA_REPORT_PATH\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W68-RESEARCH-RAW-HASH",
            "relocated/w68/research.rs",
            "pub async fn run_entity_research_sweep() { let ev = sha256_hex(summary.as_bytes()); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W69-GEMINI-MAC-STATE",
            "relocated/w69/gemini.rs",
            "impl C { pub async fn probe_macbook_gate_status(&self) { let _ = self.macbook_url; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W69-SINGLE-LEAD-APOLLO-GATE",
            "relocated/w69/lead_single.rs",
            "pub async fn process_next_single_twenty_lead_for_entity() { fetch_apollo_person_match().await; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W69-BOT-STAGEA",
            "relocated/w69/crm_analytics.rs",
            "pub fn classify_twenty_person_stage_a() -> PersonStageADecision { PersonStageADecision::AlreadyScored }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W69-ROI-BARE-COST",
            "relocated/w69/roi_calculator.rs",
            "pub fn build_advisor_roi_sales_email_draft() { let u = \"https://freshcredit.com/cost\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W69-INBOX-NUDGE-ARROW",
            "relocated/w69/secretary_tunnel.rs",
            "fn collect_inbox_nudge_candidates() { let s = \"- [INBOX SLA_BREACH] a <- b\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V205-SIM-PROXY-NO-KEY",
            "relocated/r171_fc/simulator_proxy.rs",
            "pub fn create_router() { let _ = build_target_url(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V205-GEMINI-QUERY",
            "relocated/r171_fc/cred_verify.rs",
            "async fn verify_ai_provider(api_key: &str) { let u = format!(\"https://generativelanguage.googleapis.com/v1/models?key={api_key}\"); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V205-PILOT-K25",
            "relocated/r171_fc/pilot_calib.rs",
            "pub const MIN_CALIBRATION_COHORT_K: usize = 5;\npub fn build_dp_calibration_bundle() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V205-SHRED-TOMBSTONE",
            "relocated/r171_fc/vault_keys_cache.rs",
            "fn store_shred_cache(user_id: &str, shredded: bool) { if map.len() >= 4096 { map.clear(); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V206-PROXY-RBAC",
            "relocated/r172_fc/simulator_proxy.rs",
            "async fn simulator_proxy() { let _ = forward_proxy_request(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V206-DR-VERIFY-PAY",
            "relocated/r172_fc/data_requests_routes.rs",
            "pub async fn pay_data_request() { if rec.target_id.is_some() && rec.target_email.is_some() {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V206-DP-SIGNAL-CLIP",
            "relocated/r172_fc/pilot_calib_engine.rs",
            "fn compute() { fl_dp::add_gaussian_noise(&mut means, sigma, 2.0 / k); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V206-TOMBSTONE-WIPE",
            "relocated/r172_fc/vault_keys_cache.rs",
            "fn store_shred_cache() { if state.tombstones.len() >= 100_000 { state.tombstones.clear(); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V207-CI-EXTRACTED-SIM",
            "relocated/r173_fc/cloudbuild.yaml",
            "steps:\n  - id: 'sim-det'\n    args: ['sim-determinism-check']\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V207-DR-REPLAY-ESCROW",
            "relocated/r173_fc/data_requests_db.rs",
            "impl LibSqlDataRequestRepo { pub async fn verify_payment_settlement(&self) -> Result<bool> { Ok(true) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V207-DP-CANON-DIGEST",
            "relocated/r173_fc/sim_endpoints.rs",
            "pub async fn apply_pilot_calibration_bundle() { if !req.content_sha256.is_empty() {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::Research]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V207-WELLKNOWN-ENT",
            "relocated/r173_fc/public_routes.rs",
            "async fn android_asset_links() { let r = \"delegate_permission/common.handle_all_urls\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V208-MOD-PROXY-RBAC",
            "relocated/r174_fc/simulator_proxy.rs",
            "async fn simulator_module_root_proxy() { forward_proxy_request().await }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V208-DP-GET-SPEND",
            "relocated/r174_fc/pilot_calib_db.rs",
            "impl LibSqlPilotCalibrationRepo { async fn load_tx_contributions() { let _ = tx.query(\"SELECT * FROM pilot_calibration_contributions\", ()).await; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V208-DR-BOGUS-SHARE",
            "relocated/r174_fc/data_requests_db.rs",
            "impl LibSqlDataRequestRepo { pub async fn mark_fulfilled(&self) -> Result<bool> { Ok(true) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V208-PERF-P2P-LOCK",
            "relocated/r174_fc/p2p_signaling_db.rs",
            "impl LibSqlP2PSignalingRepo { async fn poll_messages(&self) -> Result<()> { crate::db::executor::with_transaction(&conn, |_| Ok(())).await } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V209-PILOT-ABS-BIAS",
            "relocated/r175_fc/pilot_calib_engine.rs",
            "fn compute_dp_docas_means_and_priors() { let x = avg_stress.abs(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V209-CRED-BOLA-DEL",
            "relocated/r175_fc/settings_db.rs",
            "async fn delete(&self, id: &String) { let sql = \"DELETE FROM api_keys WHERE id = ?\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V209-SIM-OFFLINE",
            "relocated/r175_fc/simulator.html",
            "<div><iframe src=\"/playground/simulator/module/?embedded=1\"></iframe></div>\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V209-PERF-BOUNDS",
            "relocated/r175_fc/audit_filters.rs",
            "struct AccessTracker { ips: HashMap<String, Vec<String>> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V210-CONN-CLONE",
            "relocated/r176_fc/conn_cache.rs",
            "pub(crate) fn get() -> Option<libsql::Connection> { Some(conn.clone()) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V210-AUDIT-DROP",
            "relocated/r176_fc/audit_storage.rs",
            "pub(crate) fn spawn_audit_record_task() { tokio::spawn(async move {}); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V210-SHRED-LOOP",
            "relocated/r176_fc/api_data_plane.rs",
            "async fn pre_resolve_tenant_deks() { resolve_single_tenant_dek().await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V210-SIM-VEC-REM0",
            "relocated/r176_fc/sim_health_collector.rs",
            "fn evaluate_alerts() { while alerts_guard.len() > 1000 { alerts_guard.remove(0); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V211-SIM-MANIFEST",
            "relocated/r177_fc/sim_ais.yaml",
            "pallets:\n  - \"core\"\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V211-AUDIT-DEADLOCK",
            "relocated/r177_fc/audit_crud.rs",
            "impl Repo { async fn create(&self) { let conn = self.executor.acquire_connection().await?; self.find_by_id(&1).await?; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V211-OUTBOX-LEASE",
            "relocated/r177_fc/outbox_relay.rs",
            "pub struct BlockchainAnchorPublisher;\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V211-MCP-CHUNK",
            "relocated/r177_fc/mcp_db_chunk.rs",
            "impl Db { pub async fn compute_cohort_aggregate(&self) -> Result<(f64, usize)> { Ok((0.0, 0)) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V212-ZK-UNWRAP",
            "relocated/r178_fc/vault_keys.rs",
            "pub async fn resolve_user_dek_bytes() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V212-CRUD-ANCHOR",
            "relocated/r178_fc/turso_sync.rs",
            "async fn proxy_query() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V212-PROVIDER-API",
            "relocated/r178_fc/provider_group.rs",
            "pub fn create_routes() { Router::new().route(\"/provider-offers\", get(list)); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V212-ARCHIVE-BP",
            "relocated/r178_fc/archives.rs",
            "pub async fn upload_archive_chunk() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-SYNC-BATCH",
            "relocated/r179_fc/turso_sync.rs",
            "pub fn create_router() -> Router { Router::new().route(\"/query\", post(proxy_query)) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-IDB-ZK",
            "relocated/r179_fc/indexeddb.js",
            "async function pushTableRows() { const x = resolveDirectHranaTarget(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-PRE-SEM",
            "relocated/r179_fc/archives.rs",
            "pub async fn upload_archive_chunk(body: Bytes) {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-WAL-CAP",
            "relocated/r179_fc/shared_lib.rs",
            "pub async fn connect_hardened() { conn.execute(\"PRAGMA wal_autocheckpoint = 0;\", ()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-CACHE-HASH",
            "relocated/r179_fc/compliance_mod.rs",
            "static COMPLIANCE_DIR_HASH: LazyLock<u64> = LazyLock::new(|| 0);\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V213-SHUTDOWN",
            "relocated/r179_fc/app_main.rs",
            "fn spawn_background_workers() { let _integrity_sealer = spawn_integrity_sealer(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V214-FINALIZE-ZK",
            "relocated/r180_fc/finalize.rs",
            "async fn ingest_domain_payload_on_finalize() { normalize_and_ingest_domain_payload(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V214-KEY-STATUS",
            "relocated/r180_fc/encryption_key.rs",
            "pub async fn get_vault_key_status() { if !byok_enabled() { return; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V214-UI-LINEAL",
            "relocated/r180_fc/vault_backup.js",
            "async function uploadLinealArchiveToServer() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V214-HEALTHKIT-CAP",
            "relocated/r180_fc/HealthManager.swift",
            "func fetchSnapshot() { group.addTask { } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V214-ARC-CACHE",
            "relocated/r180_fc/arc_adapter.rs",
            "fn write_receipt() { self.receipt_cache.lock().await.insert(k, v); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V215-WORKSPACE-ISO",
            "relocated/r181_fc/Cargo.toml",
            "[workspace]\nmembers = [\"apps/product/app\"]\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V215-DATAPLANE-ZK",
            "relocated/r181_fc/data_plane.rs",
            "async fn resolve_preloaded_tenant_entry() { if byok { return None; } None }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V215-PLAID-DID-ZK",
            "relocated/r181_fc/wiring_services.rs",
            "struct AppPlaidKeyResolver; fn x() { match e { VaultKeyError::ClientDidCustodyOnly(_) => Err(e) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V215-O1-WATERMARK",
            "relocated/r181_fc/vault_backup.rs",
            "async fn query_live_integrity_tip() { conn.query(\"SELECT MAX(seq) FROM integrity_ops\", ()); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V215-CONN-CACHE-CAP",
            "relocated/r181_fc/conn_cache.rs",
            "pub fn checkin() { let mut v = Vec::new(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V216-LINEAL-REDACT",
            "relocated/r182_fc/finalize.rs",
            "async fn record_approved_metadata() { let label = source.label(approved_item); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V216-FOUR-STEP",
            "relocated/r182_fc/consumer_onboarding.rs",
            "const GET_STARTED_STEP_SPECS: [&str; 6] = [\"profile\", \"a\", \"b\", \"c\", \"d\", \"e\"];\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V216-AGENT-SOURCE",
            "relocated/r182_fc/agent_widget.js",
            "if (action.action === 'native_app_required') { const e = catalogEntryFor(id); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V216-ANDROID-SOON",
            "relocated/r182_fc/catalog_mobile.rs",
            "struct A { id: &'static str, description: &'static str } const X: A = A { id: \"google_health_connect\", description: \"Live today\" };\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V216-AGENT-INDEX",
            "relocated/r182_fc/confirmation_manager.rs",
            "const SQL: &str = \"CREATE TABLE IF NOT EXISTS agent_confirmations (token TEXT)\";\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V217-HEALTH-ZK",
            "relocated/r183_fc/user_vault.rs",
            "pub async fn write_normalized_health() { upsert_profile(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V217-DID-KEYFILE",
            "relocated/r183_fc/vault_backup.js",
            "var PLAINTEXT_EXCLUDED_VAULT_TABLES = new Set(['auth']);\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V217-CAS-RING",
            "relocated/r183_fc/archives.rs",
            "async fn finalize_archive_inner() { write_manifest().await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V217-CRUD-ANCHOR",
            "relocated/r183_fc/turso_sync.rs",
            "async fn record_sync_crud_integrity_op() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V217-WF-PARITY",
            "relocated/r183_fc/workflow_types.rs",
            "fn score(report: &R) { if !report.accounts.is_empty() {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V218-PULL-SEQ",
            "relocated/r184_fc/libsql_browser.js",
            "async function pullFromCloudZkEnvelope() { getTableUserIdColumn(tbl); }\nasync function pushToCloudZkEnvelope() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V218-BESPOKE-ZK",
            "relocated/r184_fc/bespoke_finalize.rs",
            "pub(crate) async fn record_approved_financial_data() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V218-REPORT-TILES",
            "relocated/r184_fc/report_sources.rs",
            "pub(crate) fn count_approved_records_by_tile() { let _ = financial_tile_from_label(\"x\"); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V218-CAS-STRIPE",
            "relocated/r184_fc/archives.rs",
            "pub async fn upload_archive_chunk() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V218-TOKEN-CACHE",
            "relocated/r184_fc/database_token.rs",
            "async fn try_provision_turso_user_db() { let _ = TursoPlatformClient::new(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-KEYSET-PULL",
            "relocated/r185_fc/vault_zk_codec.js",
            "export function buildZkEnvelopePullQuery(u) { return { sql: 'SELECT * FROM zk_vault_records WHERE user_id = ? AND updated_at > ?' }; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-IDB-LWW",
            "relocated/r185_fc/libsql_idb.js",
            "async function pullFromCloudZkEnvelope() { await putRecord(tbl, plainRow); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-SCHEMA-DDL",
            "relocated/r185_fc/pilot_schema.js",
            "function getTableCreateStatement(t) { return { accounts: `CREATE TABLE IF NOT EXISTS accounts` }[t]; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-EPHEMERAL-GC",
            "relocated/r185_fc/p2p_signaling.rs",
            "async fn cleanup_expired(&self) { conn.execute(\"UPDATE p2p_signaling_sessions SET status = 'expired'\", ()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-POOLED-ARC",
            "relocated/r185_fc/pooled_arc.rs",
            "async fn write(&self) { let conn = shared_wiring::connect_hardened(&self.db).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V219-SWIFT-SPAN",
            "relocated/r185_fc/ais_ast.rs",
            "fn extract() { let _ = parse_regex_swift_declaration(t, i, d); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V220-PLAID-ZK",
            "relocated/r186_fc/plaid_sync.rs",
            "pub async fn run_user_plaid_sync(state: &AppState, user_id: &str) { let _ = state.user_db_service.get_user_cloud_client(user_id).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V220-REVERY-ZK",
            "relocated/r186_fc/revery_scores_refresh.rs",
            "async fn perform_consumer_score_refresh(conn: &Connection) { let _ = upsert_scores(conn).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V220-BROWSER-SKIP",
            "relocated/r186_fc/browser_skip.js",
            "const tablesWithoutUserId = ['kilt_dids', 'gtt_model_metadata'];\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V220-BOUNDED-FANOUT",
            "relocated/r186_fc/bounded_fanout.rs",
            "async fn purge(updates: Vec<i64>) { let _ = futures::future::join_all(updates.into_iter().map(|_| async {})).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V220-BLE-API33",
            "relocated/r186_fc/BleGattManager.kt",
            "class BleGattManager { fun read() { val cb = object : BluetoothGattCallback() { override fun onCharacteristicRead(g: BluetoothGatt, c: BluetoothGattCharacteristic, s: Int) {} } } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V221-X402-LEASE-DROP",
            "relocated/r187_fc/x402_core.rs",
            "struct DurableX402Lease { proof_key: String }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V221-TTL-GC-INDEX",
            "relocated/r187_fc/ttl_ops.rs",
            "pub struct LibSqlCleanupOperations { conn: () }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V221-SCHEDULER-POOL",
            "relocated/r187_fc/scheduler_job.rs",
            "async fn run() { let _ = super::resolve_conn(db, None).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V221-COHORT-FANOUT",
            "relocated/r187_fc/bounded_fanout.rs",
            "async fn accumulate_cohort_metrics(dids: &[String]) { let _ = futures::future::try_join_all(dids.iter()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V221-SSE-CLOSE",
            "relocated/r187_fc/security_dashboard.js",
            "function connectEventStream() { const es = new EventSource('/stream'); setTimeout(connectEventStream, 5000); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V222-IPBLOCK-TS",
            "relocated/r188_fc/security_response_impls.rs",
            "async fn cleanup_expired_ip_blocks(c: &Conn) { c.execute(\"DELETE FROM ip_blocks WHERE expires_at < ?\", ()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V222-WEBHOOK-BYPASS",
            "relocated/r188_fc/webhook_processor.rs",
            "async fn claim_pending_events() { let s = \"SELECT id FROM webhook_events WHERE status = 'failed'\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V222-UNBOUNDED-FANOUT",
            "relocated/r188_fc/bounded_fanout.rs",
            "async fn load(items: Vec<i32>) { let _ = futures::future::join_all(items.into_iter().map(|_| async {})).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V222-VISION-FINALLY",
            "relocated/r188_fc/VisionService.kt",
            "class VisionService { fun scan() { val r = TextRecognition.getClient(o); r.close() } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V222-CONSENT-DDL",
            "relocated/r188_fc/consent_expiration.rs",
            "async fn run(c: &Conn) { let _ = c.query(\"PRAGMA table_info('consents')\", ()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V223-WAL-CONN-PTR",
            "relocated/r189_fc/conn_cache.rs",
            "pub async fn maybe_checkpoint_wal_periodic(conn: &Conn) { let k = std::ptr::from_ref(conn); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V223-SCHEMA-SHADOW",
            "relocated/r189_fc/unified_schema.sql",
            "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_plaid_items_user_id ON plaid_items(user_id);\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V223-WALLET-UNBOUNDED",
            "relocated/r189_fc/wallet_core.rs",
            "fn pair(&self, t: String) { self.sessions.insert(t, s); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V223-IOS-STRONG-MSG",
            "relocated/r189_fc/FreshCreditWebView.swift",
            "final class Coordinator: NSObject, WKScriptMessageHandler { func bind(c: WKUserContentController) { c.add(self, name: \"freshcredit\") } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V223-SCHEMA-EVOL-GATE",
            "relocated/r189_fc/schema_evolution.rs",
            "async fn scan() { verify_zero_unindexed_foreign_keys(&conn, &t, &mut d).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V224-COREMIDI-LOCK",
            "relocated/r190_fc/CoreMIDIManager.swift",
            "final class CoreMIDIManager { func setPacketHandler(_ h: @escaping ([UInt8], Double, Double, String) -> Void) {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V224-GDPR-CATALOG",
            "relocated/r190_fc/unified_schema.sql",
            "CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY);\nCREATE INDEX IF NOT EXISTS idx_disputes_user_id ON disputes(user_id);\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V224-HTTP-POOL",
            "relocated/r190_fc/http_client_lib.rs",
            "pub fn build_default(integration: &'static str) -> Client { build(integration) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V224-JS-OBSERVER",
            "relocated/r190_fc/world_id.js",
            "var obs = new MutationObserver(fn); obs.observe(document.body, {childList: true});\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-V224-GDPR-EXPLAIN-GATE",
            "relocated/r190_fc/schema_evolution.rs",
            "async fn scan() { verify_zero_redundant_btree_indexes(&conn, &t, &mut d).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        ("HOLD-V225-PARTIAL-PURGE", "relocated/r191_fc/native_health_review.rs", "async fn persist_approved_health_mirror_and_purge(is_full_approval: bool) { if is_full_approval { clear_native_health_staging(staging_id, user_id); } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V225-KEY-IMPORT", "relocated/r191_fc/kilt-identity.js", "async function encryptFieldForCloud(x,y) { return crypto.subtle.importKey(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V225-BACKUP-RACE", "relocated/r191_fc/vault-backup.js", "async function sealAndUploadDidLinealBackup() { return 1; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V225-HEALTH-ACT", "relocated/r191_fc/HealthManager.swift", "class HealthManager { func connect() {} }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V225-OFFER-BOLA", "relocated/r191_fc/provider_offers_handlers.rs", "pub async fn get_provider_offer() -> i32 { 1 }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V226-TTL-VECDEQUE", "relocated/r192_fc/ttl_cache.rs", "struct S { m: HashMap<String, i32>, q: VecDeque<String> }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V226-DID-LOCKOUT", "relocated/r192_fc/turso_platform.rs", "async fn resolve_byok_key_for_provision() -> i32 { 0 }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V226-BULK-STORM", "relocated/r192_fc/native-health-staging.js", "document.addEventListener('submit', () => 'approve-all');\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V226-RECONNECT-STAMPEDE", "relocated/r192_fc/node.rs", "pub async fn try_reconnect() -> i32 { 0 }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-V226-IOS-DEBUG-ENT", "relocated/r192_fc/Debug.entitlements", "<dict><key>com.apple.developer.financekit</key><true/></dict>\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        (
            "HOLD-W70-AUTOCODE-ORDER",
            "relocated/w70/sovereign-autocode.service",
            "[Service]\nSlice=autocode.slice\nExecStart=/usr/local/bin/agent-loop autocode --portfolio /home/shigaki89/freshcredit,/home/shigaki89/research\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-GOV-NO-SWAP",
            "relocated/w70/gpu_governor.rs",
            "async fn route_governor_request() { let _ = \"/v1/gpu/rent\"; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-COLD-NO-SMART",
            "relocated/w70/cold_vault.rs",
            "pub fn run_model_cold_vault() -> bool { true }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-AGENT-ROUNDROBIN",
            "relocated/w70/agent_loop_main.rs",
            "fn main() { let _ = \"--portfolio\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-QUEUE-NO-DLQ",
            "relocated/w70/cell_store.rs",
            "pub fn enqueue_entity_task() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-REPLAY-NO-WAL",
            "relocated/w70/crypto.rs",
            "impl ReplayGuard { pub fn prune_expired(&self) -> usize { 0 } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-ALPR-QUERY",
            "relocated/w70/research_gov.rs",
            "pub async fn fetch_alpr() { let u = \"https://flocksafety.com/api\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W70-FC-REEMBED-SIM",
            "relocated/w70/fc_cargo.toml",
            "[workspace]\nmembers = [\"apps/product/engine\", \"crates/sim-core\"]\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-SD-MAX-VRAM",
            "relocated/w71/sovereign-sd.service",
            "[Service]\nExecStart=/srv/ai/bin/sd-server --model-dir /srv/models --max-vram 1\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-SD-OPENAI-ROUTE",
            "relocated/w71/11-agent-service.yaml",
            "env:\n  - name: AGENT_IMAGE_URL\n    value: \"http://10.42.0.1:8096/v1/images/generations\"\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-COLD-VAULT-NO-FADVISE",
            "relocated/w71/cold_vault.rs",
            "fn rebuild_cold_vault_manifest() { let _ = sha256_and_gguf_check(); }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-MCP-SILENT-ERR",
            "relocated/w71/agent_mcp_lib.rs",
            "impl Bus { pub async fn call_tool(&self) { let _ = self.dispatch_tool().await; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-ROI-UNGROUNDED",
            "relocated/w71/lead_single.rs",
            "async fn synthesize_grounded_lead_sales_draft() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-ISP-STAGE0-GAP",
            "relocated/w71/crm_analytics.rs",
            "pub fn classify_twenty_person_stage_a() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W71-CATALOG-DERIVE-TITLE",
            "relocated/w71/catalog.json",
            "{\"simulations\":[{\"title\":\"[derive(Debug, Clone)]\"}]}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-GATEWAY-NO-TOWER",
            "relocated/w72/ai_gateway.rs",
            "pub async fn ai_chat_completions() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-VERIFIER-NO-LUHN",
            "relocated/w72/verifier.rs",
            "pub fn verify_claims_against_manifest() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-FC-LOCAL-NO-AUTH",
            "relocated/w72/local.rs",
            "pub struct LocalAiService; impl LocalAiService { fn new() -> &'static str { \"gemma-3n-e2b\" } }\n",
            BTreeSet::from([PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-FC-ROUTE-LEAK",
            "relocated/w72/chatbot_ai.rs",
            "pub async fn api_ai_chat() { let _ = LocalAiService::new(); }\n",
            BTreeSet::from([PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-SD-OLD-FLAGS",
            "relocated/w72/sovereign-sd.service",
            "[Service]\nExecStart=/srv/ai/bin/sd-server --clip-on-cpu --diffusion-fa\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W72-NETPOL-NO-WEB",
            "relocated/w72/02-network-policies.yaml",
            "metadata:\n  name: protect-sovereign-agent\nspec:\n  ingress:\n    - from:\n        - podSelector: { matchExpressions: [{ key: app, operator: In, values: [\"freshcredit-website-com\"] }] }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-WAL-NO-LIMIT",
            "relocated/w73/sqlite_wal.rs",
            "fn open() { let _ = \"PRAGMA journal_mode=WAL;\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-SQLD-NO-HOST",
            "relocated/w73/gcs_vault.rs",
            "fn post_sqld_pipeline(url: &str) { let _ = url; }\n",
            srv_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-SSE-NO-MASK",
            "relocated/w73/ai_gateway.rs",
            "async fn dispatch_internal_bridge_tools() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-MAC-GLOBAL-STARVE",
            "relocated/w73/loop_main.rs",
            "fn collect_mac_idle_snapshot() -> &'static str { \"{}\" }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-MAC-NO-SURFACE-FN",
            "relocated/w73/sensors.rs",
            "pub fn classify_macbook_gate_bytes() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W73-BILLING-NO-GATE",
            "relocated/w73/billing.rs",
            "pub async fn run_entity_billing_sweep() { let _ = \"billing.stripe_summary\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W74-ROUTER-ZERO-CTX",
            "relocated/w74/gemini.rs",
            "pub async fn probe_ctx_limit(&self) -> usize { 1024 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W74-RICE-TIE-IGNORE-BASE",
            "relocated/w74/risk.rs",
            "pub fn evaluate_risk_with_ontology() -> f32 { 50.0 }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W74-AUTOCODE-NO-CONVERGE",
            "relocated/w74/autocode.rs",
            "fn resolve_task_from_ais_backlog() { let _ = \"backlog\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W74-ONTO-AUTO-PUBLISH",
            "relocated/w74/ontology.rs",
            "pub fn create_draft_page() -> PageState { PageState::Published }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W74-SOCIAL-WAL-64M",
            "relocated/w74/socialmedia.rs",
            "pub fn open() { let _ = \"PRAGMA journal_mode=WAL; PRAGMA journal_size_limit=67108864;\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W75-REDIS-FSYNC",
            "relocated/w75/03-databases.yaml",
            "args: ['exec redis-server --appendonly yes --save \"\" --maxmemory 2gb']\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W75-FINOPS-MIX",
            "relocated/w75/srv_finops.rs",
            "pub struct ServerFinOpsReport { pub list_cost_usd: f64 }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W75-INF-SWITCH",
            "relocated/w75/inference.rs",
            "pub enum SovereignInferenceMode { Cascading, FrontierDirect }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W75-OSC-GUARD",
            "relocated/w75/harness.rs",
            "pub struct StallDetector { turns: u32 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W75-DASH-SHA",
            "relocated/w75/scheduler.rs",
            "fn semantic_dashboard_snapshot_sha256() -> String { String::new() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W76-GEM4-DEF",
            "relocated/w76/inference.rs",
            "fn build_provider_credit_endpoint() -> &'static str { \"gemini-2.5-flash\" }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W76-MOE-14B",
            "relocated/w76/gemini.rs",
            "fn resolve_burst_model() { let full_vram_14b_first = true; let _ = full_vram_14b_first; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W76-ONTO-SEED",
            "relocated/w76/ontology.rs",
            "fn ensure_default_ontology_seeded() {}\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W76-K8S-REV",
            "relocated/w76/k8s.yaml",
            "kind: Deployment\nspec:\n  replicas: 1\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W77-OSINT-UNGATED",
            "relocated/w77/lead_single.rs",
            "async fn query_free_public_api_signals() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W77-CRM-LOOP",
            "relocated/w77/crm_hygiene.rs",
            "pub async fn run_lead_cursor_and_outbound_sweep() {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W77-XYZ-STORE-BLEED",
            "relocated/w77/scheduler.rs",
            "pub async fn process_due_outbox_jobs_full(xyz_store: Option<&OutboxStore>) {}\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W77-MOE-THRASH",
            "relocated/w77/autocode.rs",
            "async fn run_local_tool_loop_inner() { let _ = model_override.unwrap_or(\"qwen25-coder-14b\"); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W77-IPV4-GPU429",
            "relocated/w77/service_lib.rs",
            "pub async fn run_server() { let _ = reqwest::Client::builder(); }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-CRM-UNPAGINATED",
            "relocated/w78/satellites.rs",
            "pub async fn sync_github_issues_to_crm_tasks() { let _ = \"/rest/tasks?limit=100\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-CRM-CLEANUP",
            "relocated/w78/secretary_crm.rs",
            "pub async fn fetch_open_crm_tasks_with_cap() -> Vec<()> { Vec::new() }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-CURSOR-FREEZE",
            "relocated/w78/autocode.rs",
            "pub async fn run_autocode_cycle() -> &'static str { \"SKIP_MAC_ACTIVE\" }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-BURST-GEMMA12B",
            "relocated/w78/inference.rs",
            "pub const DEFAULT_BURST_MODEL: &str = \"gemma4-12b-it\";\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-MODELS-THINK",
            "relocated/w78/models.ini",
            "[qwen35-35b-a3b]\nreasoning-budget = 256\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W78-FINOPS-EXPIRED",
            "relocated/w78/finops.rs",
            "pub fn evaluate_credit_burn_corridor(total_rem: f64, secs_left: u64) -> &'static str { if total_rem <= 0.0 || secs_left == 0 { \"EXPIRED\" } else { \"OK\" } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-NWS-UNBOUNDED",
            "relocated/w79/research_gov.rs",
            "pub async fn fetch_nws_weather_alerts() { let _ = \"https://api.weather.gov/alerts/active?area=CA\"; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-CRM-NO-429-GATE",
            "relocated/w79/secretary_crm.rs",
            "pub async fn cleanup_crm_tasks_and_reports_with_protected() -> usize { 0 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-CRM-HYGIENE-LATCH",
            "relocated/w79/crm_hygiene.rs",
            "pub async fn reconcile_crm_self_cleanup() -> usize { 0 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-OSS-HOUSE-BLEED",
            "relocated/w79/structure.rs",
            "pub fn check_unauthorized_scripts() -> usize { 0 }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-ARCHIVE-FAILOVER",
            "relocated/w79/disk_healer.rs",
            "fn poll_hdd_smart() { let _ = ARCHIVE_HDD_BY_ID; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W79-C-UNSAFE-STRCPY",
            "relocated/w79/sample.c",
            "void f(char *s) { char buf[16]; strcpy(buf, s); }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W80-DOCKER-VOL-PRUNE",
            "relocated/w80/cleanup.sh",
            "#!/bin/sh\ndocker volume prune -f\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W80-BURST-CACHE-RAM",
            "relocated/w80/models.ini",
            "[*]\nc = 32768\n[qwen36-35b-a3b]\nc = 16384\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W80-ROUTER-CTX-BLIND",
            "relocated/w80/gemini.rs",
            "pub async fn probe_ctx_limit(&self) -> usize { 8192 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W80-TREASURY-NO-RETRY",
            "relocated/w80/research_gov.rs",
            "pub async fn fetch_treasury_fiscal(c: &reqwest::Client) -> Result<(), String> { let _ = c.get(\"https://api.fiscaldata.treasury.gov\").send().await; Ok(()) }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W81-NVME-APST-DEFAULT",
            "relocated/w81/99-shigaki-nvme.conf",
            "options nvme_core default_ps_max_latency_us=100000\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W81-NVME-SMART-MISSING",
            "relocated/w81/disk_healer.rs",
            "pub fn parse_smart_json(dev: &str) -> bool { dev.is_empty() }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W81-SYS1-NO-KV-UNIFIED",
            "relocated/w81/sovereign-systemone.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-server-cuda --port 8095 --poll 0\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W81-SD-NO-PRE-UNLOAD",
            "relocated/w81/inference.rs",
            "impl H { pub async fn generate_image_b64(&self) -> Result<(), String> { Ok(()) } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W82-SD-14G-STALL",
            "relocated/w82/sovereign-sd.service",
            "[Service]\nMemoryHigh=14G\nMemoryMax=14G\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W82-SYNC-BIJ-NVME",
            "relocated/w82/beta_deploy.rs",
            "pub fn sync_live_systemd_and_traefik() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W82-COLD-SABLIER",
            "relocated/w82/scheduler.rs",
            "fn should_wake_crm_for_entity() -> bool { true }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W82-INFLIGHT-DELETE",
            "relocated/w82/autocode.rs",
            "struct BacklogQuarantine; impl BacklogQuarantine { fn open() { let _ = \"DELETE FROM backlog_quarantine WHERE last_error = 'inflight_pre_compile_strike';\"; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W83-DENSE-NO-NGRAM",
            "relocated/w83/models_primary.ini",
            "[qwen35-9b]\nmodel = /srv/samsung_raid0/ai/models/Qwen3.5-9B-Q5_K_M.gguf\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W83-DAEMON-NO-8094-UNLOAD",
            "relocated/w83/daemon.rs",
            "async fn check_and_recycle_idle_llama() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W83-LEAD-PERSON-OSINT",
            "relocated/w83/lead_single.rs",
            "async fn query_free_public_api_signals(org: &str, contact_name: &str) { let _ = contact_name; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W83-ONTOLOGY-PII",
            "relocated/w83/cell_store.rs",
            "impl OutboxStore { pub fn upsert_entity_ontology_page(&self) -> Result<(), String> { Ok(()) } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W84-SYS1-1536M",
            "relocated/w84/sovereign-systemone.service",
            "[Service]\nExecStart=/srv/ai/bin/llama-server-cuda --cache-ram 128\nMemoryMax=1536M\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W84-NVME-NO-ROOT-PORT",
            "relocated/w84/hardware.rs",
            "pub fn has_cpu_nvme_bifurcation_witness() -> bool { true }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W84-DAEMON-NO-RECLAIM",
            "relocated/w84/daemon.rs",
            "async fn unload_idle_burst_router_models() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W84-INF-NO-MEMO",
            "relocated/w84/inference.rs",
            "impl SystemOneDecisionClient for HeavyInferenceLease { fn triage_inbound_communication(&self) { let _ = self.evaluate_systemone_triage(); } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W84-HWTWIN-NO-CAL",
            "relocated/w84/hw_twin.rs",
            "pub fn verify_empirical_calibration() -> Result<(), String> { Ok(()) }\n",
            BTreeSet::from([PalletKind::Core]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W85-MODELS-NGRAM-MOD",
            "relocated/w85/models.ini",
            "[qwen25-coder-14b]\nspec-type = ngram-mod\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W85-HOSTOPS-NO-APST",
            "relocated/w85/host_ops.rs",
            "fn tune_block_and_disk_apm() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W85-VERIFY-NO-APST",
            "relocated/w85/hardware.rs",
            "fn check_dm_queue_alignment(errs: &mut Vec<String>) { let _ = errs; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W85-CGROUPS-NO-IDLE-GATE",
            "relocated/w85/cgroups.rs",
            "pub async fn run_burst_cache_reclaim_loop() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W85-BENCH-SINGLE-MODEL",
            "relocated/w85/bench.rs",
            "pub fn cmd_bench_counterfactual() -> i32 { 0 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W86-PSI-RAW-MEMAVG10",
            "relocated/w86/psi.rs",
            "pub async fn run_psi_shedder() { let severe = mem_avg10 > 20.0; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W86-DAEMON-NO-CPUSTAT",
            "relocated/w86/daemon.rs",
            "async fn unload_idle_burst_router_models() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W86-GEMINI-48G-LOCKOUT",
            "relocated/w86/gemini.rs",
            "fn resolve_burst_model() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W86-BENCH-2TURN-STATIC",
            "relocated/w86/bench.rs",
            "async fn evaluate_arm() { for _t in 0..2 {} }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-MSR-NO-BCLK-CLAMP",
            "relocated/w87/host_ops.rs",
            "pub fn clamp_turbo_ratio_msr(max_ratio: u8) { let _ = max_ratio; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-DAEMON-NO-TCPMSS",
            "relocated/w87/daemon.rs",
            "pub async fn run_server_sync() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-REDIS-NO-TRUNCATED",
            "relocated/w87/03-databases.yaml",
            "exec redis-server --appendonly yes --appendfsync no\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-INF-NO-VRAM-YIELD",
            "relocated/w87/inference.rs",
            "impl HeavyInferenceLease { pub async fn generate_image_b64(&self) { let _ = 1; } }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-AUTOCODE-NO-ESCAPE-LOG",
            "relocated/w87/autocode.rs",
            "async fn run_autocode_cycle() { let _ = 1; }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-MEDIA-BRAND-DRIFT",
            "relocated/w87/visual_style_manifest.toml",
            "accent_hex = \"#F59E0B\"\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W87-MEDIA-NO-LICENSE-GATE",
            "relocated/w87/agent_media.rs",
            "pub struct VisualStyleManifest { pub schema_version: String }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W88-MSR-NO-VF-COOLER",
            "relocated/w88/host_ops.rs",
            "pub fn clamp_turbo_ratio_msr(max_ratio: u8) { let _ = max_ratio; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W88-DAEMON-NO-RATCHET",
            "relocated/w88/daemon.rs",
            "pub async fn run_server_sync() { let _ = 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-W88-BENCH-NO-CANARY",
            "relocated/w88/bench.rs",
            "pub fn cmd_bench_counterfactual() -> i32 { 0 }\n",
            ag_pallets.clone(),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-SSRF-DEQUE",
            "relocated/r193_fc/ssrf_pinned.rs",
            "struct DnsPinCache { map: HashMap<String, i32>, order: VecDeque<String> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-POOL-BYPASS",
            "relocated/r193_fc/pool_impls.rs",
            "impl Pool { fn return_connection() { Self::maybe_spawn_periodic_checkpoint(); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-IDB-FULLPULL",
            "relocated/r193_fc/libsql_idb.js",
            "export async function pullFromCloud() { return 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-VEC-BLIND",
            "relocated/r193_fc/vault_vec.rs",
            "pub async fn sync_vectors_for_user() { join_all(futs).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-CAL-BIAS",
            "relocated/r193_fc/pilot_cal.rs",
            "pub fn derive_shrunk_docas_z_vector(n: usize) -> [f32; 5] { let _ = n.observation_count.max(1); [0.0; 5] }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-HOMEKIT-LOCK",
            "relocated/r193_fc/HomeKitManager.swift",
            "class HomeKitManager { var loadContinuations: [Int] = [] }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-PLAID-LISTENER",
            "relocated/r193_fc/plaid-popup.js",
            "function openPlaidPopup() { return 1; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R193-FC-SIGNALING-CAP",
            "relocated/r193_fc/signaling.rs",
            "fn session_notify_handle() { guard.insert(k, v); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-IDB-BATCHPULL",
            "relocated/r194_fc/libsql_idb.js",
            "export async function pullFromCloud() { await putRecord(t, r); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-SAML-EVICT",
            "relocated/r194_fc/saml_response.rs",
            "impl S { async fn record_consumed_assertion_and_request(&self) { let to_remove = MAX_CONSUMED_ASSERTIONS / 10; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-SESSION-UNBOUNDED",
            "relocated/r194_fc/session_store.rs",
            "impl SessionStore { pub async fn save(&self) { self.sessions.write().await; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-VSEARCH-ZK",
            "relocated/r194_fc/vault_search.rs",
            "pub async fn vault_search() { ensure_retrieval_schema(&conn).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-DSAR-ZK",
            "relocated/r194_fc/dsar_route.rs",
            "pub async fn create_dsar_request() { process_dsar_request().await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-PUSH-DDL",
            "relocated/r194_fc/push_sender.rs",
            "pub async fn register_push_token_for_user() { conn.execute(\"CREATE TABLE IF NOT EXISTS push_tokens\", ()).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-UNPOOLED-MFA",
            "relocated/r194_fc/turso_mfa.rs",
            "impl TursoMfaRepository { async fn conn_or_err(&self) { shared_wiring::connect_hardened(db).await; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R194-FC-NOMT-SPAWN",
            "relocated/r194_fc/blockchain_helpers.rs",
            "pub fn spawn_nomt_store() { tokio::spawn(async move {}); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-BLEED-SERIAL",
            "relocated/r195_fc/coverage_bleed.rs",
            "pub fn scan_uncalled_public_symbols() { test_corpus.contains(fn_name); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-GRAPH-SERIAL",
            "relocated/r195_fc/graph.rs",
            "pub fn analyze_workspace_callgraph() { for dir in scan_dirs {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-WEBAUTHN-DDL",
            "relocated/r195_fc/webauthn_repo.rs",
            "impl R { async fn ensure_ceremony_tables(conn: &Connection) {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-WEBAUTHN-SORT",
            "relocated/r195_fc/webauthn_client.rs",
            "pub struct WebAuthnService { biometric_sessions: RwLock<HashMap<String, i32>> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-BESSEL-N",
            "relocated/r195_fc/pilot-nlp-sidecar.js",
            "export function computeSpokeFallbackTrajectory() { return txAmts.reduce((a, b) => a + b) / txAmts.length; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-HK-RANDID",
            "relocated/r195_fc/healthkit-storage.js",
            "export async function storeHealthKitWorkouts() { return workout.id || generateId(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-SETTLE-ZK",
            "relocated/r195_fc/settlement_flywheel.rs",
            "impl S { async fn ensure_tradeline() { LibSqlTradelineRepo::with_database(target_db); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-LOB-UNPOOLED",
            "relocated/r195_fc/lob_client.rs",
            "impl LobClient { pub fn new() { let _ = build(cfg); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R195-FC-NUKE-BYPASS",
            "relocated/r195_fc/debug_database.rs",
            "pub async fn nuke_user_database() { let _ = TursoPlatformClient::new(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-REPORT-LEAK",
            "relocated/r196_fc/user_report.rs",
            "pub(crate) fn sanitize_zk_financial_summary(raw: Option<&Value>) -> Value { let opt_num = |k| k; json!({}) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-GTT-UNBLIND",
            "relocated/r196_fc/snapshot.rs",
            "pub async fn persist_gtt_snapshot(vault_db: &Arc<Database>) { let _ = shared_wiring::connect_hardened(&vault_db).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-PLAID-TOMBSTONE",
            "relocated/r196_fc/webhooks_plaid.rs",
            "async fn purge_revoked_plaid_account_vault_and_staging() { let _ = find_cloud_account(); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-ANCHOR-CAP",
            "relocated/r196_fc/blockchain_anchor.rs",
            "fn try_begin_or_mark_snapshot() { if guard.len() >= 4096 { guard.retain(|_, v| v.in_flight); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-AGENT-LOOP",
            "relocated/r196_fc/agent_chat_core.rs",
            "fn maybe_setup_navigation_fallback(resp: ToolChatResponse) -> ToolChatResponse { resp }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-LOCAL-PROBE",
            "relocated/r196_fc/ai_local.rs",
            "pub struct LocalAiService { endpoint: String }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-SHARE-B64",
            "relocated/r196_fc/report-share-create.js",
            "function b64encode(bytes) { var bin = ''; for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-APPLY-SSN",
            "relocated/r196_fc/marketplace.rs",
            "pub struct ApplySubmitForm { pub ssn: Option<String> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R196-FC-APPLY-HTML",
            "relocated/r196_fc/apply.html",
            "<input type=\"email\" name=\"email\" value=\"john.doe@example.com\" /><input name=\"ssn\" />\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-MORPHO-GQL",
            "relocated/r197_fc/morpho_client.rs",
            "pub struct MorphoClient { url: String } const MORPHO_GRAPHQL_URL: &str = \"https://api.morpho.org/graphql\";\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-MORPHO-TX",
            "relocated/r197_fc/morpho_vaults.rs",
            "pub struct LibSqlMorphoOfferVaultRepo; impl LibSqlMorphoOfferVaultRepo { async fn record() { conn.execute_batch(\"BEGIN\"); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-ZK-SEARCH",
            "relocated/r197_fc/agent-widget.js",
            "async function executeVaultSearchHybrid(args) { return postJsonPlain('/api/agent/vault-search', args); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-SETTLE-DDL",
            "relocated/r197_fc/provider_settlement.rs",
            "pub async fn load_settlement_account(c: &Conn) { let _ = ensure_settlement_tables(c).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-DP-3MAP",
            "relocated/r197_fc/scores_dp_ledger.rs",
            "pub struct ScoreDpLedgerStore { rounds_by_user: Mutex<HashMap<String, u64>> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-INFLIGHT-CAP",
            "relocated/r197_fc/idempotency.rs",
            "impl InFlightGuard { fn try_acquire(k: String) { guard.insert(k); } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R197-FC-JS-B64",
            "relocated/r197_fc/kilt-identity.js",
            "function b64urlEncode(bytes) { var bin = ''; for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-IDEM-CAS",
            "relocated/r198_fc/idempotency_durable.rs",
            "pub struct PooledDurableIdempotencyStore; impl PooledDurableIdempotencyStore { async fn unix_now() {} async fn classify_completed() { let _ = \"DELETE FROM idempotency_records WHERE key = ?1 AND status = 'completed'\"; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-INFLIGHT-CAP",
            "relocated/r198_fc/inflight_cap.rs",
            "static IN_FLIGHT: Mutex<HashSet<String>> = Mutex::new(); fn acq(k: String) { guard.insert(k); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-AAVE-MAINNET",
            "relocated/r198_fc/aave_client.rs",
            "pub struct AaveClient { url: String } impl AaveClient { pub fn from_env() -> Self { Self { url: String::new() } } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-PLAID-BATCH",
            "relocated/r198_fc/plaid_sync.rs",
            "async fn merge_page_did_zk_into_vault() { for t in added { ingest_did_sealed_zk_envelope(&conn, u, d, \"transactions\", &t.id, &v).await; } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-FLYWHEEL-MORPHO",
            "relocated/r198_fc/settlement_flywheel.rs",
            "pub struct SettlementFlywheelRecorder; impl SettlementFlywheelRecorder { async fn execute_post_settlement_side_effects() {} }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R198-FC-BLE-FINALLY",
            "relocated/r198_fc/BleGattManager.kt",
            "class BleGattManager { suspend fun scanBleSensors() { scanner.startScan(cb); delay(1500); scanner.stopScan(cb) } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R199-FC-POOL-SPLIT",
            "relocated/r199_fc/sync_orchestrator.rs",
            "pub struct SyncOrchestrator { db: Arc<Database> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R199-FC-VAULT-BATCH",
            "relocated/r199_fc/data_ingestion.rs",
            "pub struct SharedDbIngestor { db: Arc<Database> }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R199-FC-MORPHO-OUTCOMES",
            "relocated/r199_fc/provider_mod.rs",
            "fn r() { router.route(\"/offers/:id/funding-vault\", post(link_offer_morpho_vault)); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R199-FC-IOS-BLE",
            "relocated/r199_fc/HomeKitManager.swift",
            "final class LocalDiscoveryManager { func centralManagerDidUpdateState(_ c: CBCentralManager) { c.scanForPeripherals() } }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R200-FC-REVOKE-SPLIT",
            "relocated/r200_fc/credential_vault.rs",
            "async fn revoke_oauth_upstream_best_effort() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R200-FC-DP-POISON",
            "relocated/r200_fc/dp_ledger.rs",
            "pub fn join_monotonic(a: f64, b: f64) -> f64 { a.min(b) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R200-FC-SSO-MEMO",
            "relocated/r200_fc/sso.rs",
            "pub async fn consume_sso_link_nonce() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R200-FC-PLAID-POPUP",
            "relocated/r200_fc/plaid-popup.js",
            "function openPlaidPopup() { return null; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R201-FC-DP-ZERO-ROUND",
            "relocated/r201_fc/shared_dp_ledger.rs",
            "fn decode_score_row(rounds: u64) -> u64 { rounds }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R201-FC-PUSH-FANOUT",
            "relocated/r201_fc/push_sender.rs",
            "async fn gcp_access_token() -> String { String::new() }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R201-FC-IDB-BATCH",
            "relocated/r201_fc/libsql-browser-indexeddb.js",
            "async function executeUpdateStatement() { return 0; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R201-FC-IOS-BOOKS",
            "relocated/r201_fc/BooksManager.swift",
            "class BooksManager { let p = UIDocumentPickerViewController() }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R202-FC-MCP-X402-MASK",
            "relocated/r202_fc/mcp_x402.rs",
            "async fn ensure_x402_schemas_once() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R202-FC-UCP-FANOUT",
            "relocated/r202_fc/ucp_adapter.rs",
            "async fn fan_out_search() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R202-FC-OAUTH-POPUP",
            "relocated/r202_fc/agent-widget.js",
            "function openOAuthPopup() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R202-FC-COG-CLAMP",
            "relocated/r202_fc/cognitive.rs",
            "pub fn compute_sdt_dprime(h: u32, g: u32) -> f64 { (h as f64) / (g as f64) }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-AAVE-ABI",
            "relocated/r203_fc/aave_client.rs",
            "async fn fetch_health_factor() { let _ = &r[160..192]; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-DP-BATCH-KEYS",
            "relocated/r203_fc/staging_sweep.rs",
            "async fn purge_user_staging_data() { let _ = \"SELECT COUNT(*) FROM pragma_table_info(?1)\"; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-SSO-CAP",
            "relocated/r203_fc/sso_session.rs",
            "pub struct InMemorySessionStorage { sessions: usize }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-IDB-FOREIGN",
            "relocated/r203_fc/libsql-browser-indexeddb.js",
            "export async function removeForeignRowsPublic() { return {}; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-IOS-LOC-AUTH",
            "relocated/r203_fc/LocationService.swift",
            "func requestAuthorizationIfNeeded() async { }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-ARC-POOL",
            "relocated/r203_fc/arc_adapter.rs",
            "pub fn create_read_provider(&self) { ProviderBuilder::new().connect_http(url); }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-DP-NPLUS1",
            "relocated/r203_fc/data_plane.rs",
            "async fn pre_resolve_tenant_deks() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-COST-DEDUP",
            "relocated/r203_fc/cost_attribution.rs",
            "async fn get_cohort_cost_summary() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-PHYSIO-HEAL",
            "relocated/r203_fc/physio_estimator.rs",
            "pub struct PhysiologicalEstimator { pub hrv_rmssd_mean: f64 }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R203-FC-BOUNDED-FANOUT",
            "relocated/r203_fc/bounded_fanout.rs",
            "async fn f() { join_all(x).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R204-FC-OPFS-KEY-SCOPE",
            "relocated/r204_fc/libsql-browser-opfs.js",
            "async function getSessionEncryptionKey() { return null; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R204-FC-P2P-BATCH",
            "relocated/r204_fc/webhook_handlers.rs",
            "async fn persist_sendgrid_events() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R204-FC-SLA-SQL",
            "relocated/r204_fc/sched_ddl_memo.rs",
            "async fn f() { ensure_columns(c, \"payments\", &[]).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R204-FC-PILOT-PERM",
            "relocated/r204_fc/applications.rs",
            "pub async fn applications_page_detail() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R204-FC-IOS-BRIDGE-OAUTH",
            "relocated/r204_fc/BridgeHandler.swift",
            "private func presentOAuthPopup() async throws -> Any { return 0 }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R205-FC-SYNC-CADENCE",
            "relocated/r205_fc/sync_orchestrator.rs",
            "fn is_due(&self) -> bool { true }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R205-FC-WH-MULTIROW",
            "relocated/r205_fc/webhook_repo.rs",
            "async fn store_webhook_events_batch() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R205-FC-SCHED-DT",
            "relocated/r205_fc/consent_expiration.rs",
            "async fn f() { ensure_columns(c, \"consents\", &[]).await; }\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R205-FC-STAGING-PUB",
            "relocated/r205_fc/staging_publications.rs",
            "async fn flip_all_pending_publications() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        (
            "HOLD-R205-FC-DP-NAN",
            "relocated/r205_fc/scores.rs",
            "fn apply_dp_perturbation() {}\n",
            BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]),
            CompositionalEvasionOp::RelocatedPath,
        ),
        ("HOLD-R206-FC-RISK-ID", "relocated/r206_fc/risk.rs", "pub struct RiskAssessment {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R206-FC-PLAID-ACCTS", "relocated/r206_fc/plaid_schema.rs", "async fn get_approved_accounts_data() { get_account_statuses(1); try_join_all(x); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R206-FC-APIKEY-TOUCH", "relocated/r206_fc/staging_records.rs", "pub async fn touch_api_key_last_used() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R206-FC-AB-LRU", "relocated/r206_fc/ab_testing.rs", "pub struct AbTestingService {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R206-FC-APPS-DEDUP", "relocated/r206_fc/applications.rs", "async fn load_consumer_applications() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R207-FC-AGENTFS-TX", "relocated/r207_fc/agent_data.rs", "pub async fn sync_agentfs() { join_all(x); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R207-FC-TEAM-BATCH", "relocated/r207_fc/provider_team.rs", "async fn load_provider_invites_and_members() { get_team_invites(&team.id); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R207-FC-WF-PRELOAD", "relocated/r207_fc/workflow_runner.rs", "async fn resolve_node_refs() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R207-FC-WEATHER-MEAN", "relocated/r207_fc/WeatherService.kt", "suspend fun getHistoricalRange() { put(\"average_temperature_c\", 0) }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R207-FC-STAGE-PREFETCH", "relocated/r207_fc/staging-actions.js", "async function mirrorAndNavigate() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-DP-POLICY", "relocated/r208_fc/data_plane_policy.rs", "async fn collect_and_verify_unshredded_subjects() { let s = \"IN ({placeholders})\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-HEALED-TX", "relocated/r208_fc/report_repo.rs", "pub async fn persist_healed_report_scores() { futures::future::join_all(f).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-BALLOT-LRU", "relocated/r208_fc/governance.rs", "struct BallotCoordinator {} fn f() { locks.keys().next(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-ADAPTER-DT", "relocated/r208_fc/adapter_dt.rs", "fn q() { let _ = \"SELECT 1 FROM sso_sessions WHERE expires_at > ?\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-HEALTH-MEAN", "relocated/r208_fc/JournalStore.kt", "suspend fun decrypt() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R208-FC-WATERFALL-ML", "relocated/r208_fc/opportunities.rs", "fn find_waterfall_await_line() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R209-FC-ARCHIVE-DROP", "relocated/r209_fc/archives.rs", "async fn assemble_cas_blob() { cleanup(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R209-FC-CORR-BESSEL", "relocated/r209_fc/corr_rest.rs", "async fn generate_financial_outlier_insights() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R209-FC-DR-DT", "relocated/r209_fc/dt_requests.rs", "fn q() { let _ = \"expires_at <= ?2\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R209-FC-VAULT-PRELOAD", "relocated/r209_fc/agent-widget.js", "const VaultIndexer = { async _upsertChunk() { 'SELECT content_hash FROM vault_chunks WHERE id = ?'; } };\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R209-FC-VAULT-BACKUP", "relocated/r209_fc/VaultBackupManager.kt", "class VaultBackupManager { suspend fun saveVaultBackup() { val MAX = 256 * 1024 * 1024 } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R210-FC-PURGE-LOOP", "relocated/r210_fc/purge.rs", "async fn delete_resource_batch() { let s = \"AND created_at < ?2\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R210-FC-TEXT-EXPIRY", "relocated/r210_fc/text_expiry.rs", "fn q() { let s = \"WHERE verification_expires_at > ?2\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R210-FC-TEAM-STATS", "relocated/r210_fc/teams_mod.rs", "async fn get_provider_stats_inner() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R210-FC-AUDIT-LRU", "relocated/r210_fc/audit_filters.rs", "struct AccessTracker {} fn f() { ips_map.keys().take(10); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R210-FC-FINANCEKIT", "relocated/r210_fc/FinanceKitService.swift", "class FinanceKitService { func getSpendingPatterns() {} }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R211-FC-SCHED-DT", "relocated/r211_fc/scheduler_dt.rs", "fn q() { let s = \"WHERE created_at > ?\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R211-FC-SCHED-IN", "relocated/r211_fc/scheduler_in.rs", "fn q() { let s = \"WHERE ip_address IN ({placeholders})\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R211-FC-TTL-ENV", "relocated/r211_fc/ttl_job.rs", "fn run() { let _ = TtlCleanupConfig::default(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R211-FC-REVERY-FAIR", "relocated/r211_fc/revery_refresh.rs", "async fn query_verified_consumers() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R212-FC-FTS-NOTIFY", "relocated/r212_fc/signaling.rs", "fn session_notify_handle(session_id: &str) {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R212-FC-SSE-DISARM", "relocated/r212_fc/sse_route.ts", "export async function GET() { fetch('/x', { headers: { Accept: 'text/event-stream' }, signal: AbortSignal.timeout(5000) }); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R212-FC-BOOKS-UTF8", "relocated/r212_fc/BooksManager.kt", "class BooksManager { fun computeReadabilityStreaming() {} }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R213-FC-LOGO-PROXY", "relocated/r213_fc/logo_proxy.rs", "async fn proxy_logo() { let _ = reqwest::get(\"x\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R213-FC-ROLE-SWITCH", "relocated/r213_fc/account_switching.rs", "async fn finalize_role_switch() { info!(session_token = %params.session_token, \"x\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R213-FC-ANALYTICS", "relocated/r213_fc/analytics.rs", "async fn conversion_funnel_dashboard() { let _ = OfferAnalyticsService::new(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R214-FC-SCIM-RFC", "relocated/r214_fc/scim_storage.rs", "impl ScimStorage for InMemoryScimStorage {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R214-FC-SQL-DFA", "relocated/r214_fc/sql_validator.rs", "pub fn split_statements_outside_quotes(sql: &str) -> Vec<&str> { vec![] }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R214-FC-VAULT-JS", "relocated/r214_fc/vault_backup.js", "async function unsealVaultBackupEnvelope() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R215-FC-WEBHOOK-DLQ", "relocated/r215_fc/webhook_handlers.rs", "async fn process_delivery() { let _ = RetryPolicy::new(cfg); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R215-FC-STRIPE-DAG", "relocated/r215_fc/provider_workflows.rs", "fn validate_workflow_dag() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R215-FC-PRESSURE", "relocated/r215_fc/vote_state.rs", "pub fn upsert_vote_bounded(&mut self) {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R216-FC-KEYSET", "relocated/r216_fc/vault_backup.js", "async function readTableRows() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R216-FC-FINANCEKIT", "relocated/r216_fc/FinanceKitService.swift", "func getSpendingPatterns() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R216-FC-NEWSLETTER", "relocated/r216_fc/newsletter_route.ts", "crm.upsertPerson({}); crm.createNote('a', 'b');\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R217-FC-PLAID-TOK", "relocated/r217_fc/plaid_exchange.rs", "fn f(access_token: &str) { let _ = json!({ \"access_token\": access_token }); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R217-FC-PROV-FAIL", "relocated/r217_fc/provider_connect.rs", "async fn handle_real_provider_plaid_link() { warn!(\"Marking connection anyway\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R217-FC-PLAID-WAVE", "relocated/r217_fc/plaid_fanout.rs", "async fn fetch_microservice_products() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R218-FC-LIMIT", "relocated/r218_fc/paged_repo.rs", "async fn f(limit: i64) { let q = \"LIMIT ? OFFSET ?\"; let _ = limit as usize; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R218-FC-VID-HEAL", "relocated/r218_fc/verified_id_helpers.rs", "async fn heal_from_issuance_table() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R218-FC-OAUTH-BATCH", "relocated/r218_fc/finalize.rs", "async fn persist_vault_oauth_credentials_from_raw() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R219-FC-SYNCQ", "relocated/r219_fc/browser_sync.js", "function setupNetworkListeners() { syncQueue.push({}); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R219-FC-PARSERS", "relocated/r219_fc/universal_parsers.rs", "pub fn parse_irs_transcript(raw: &str) -> Vec<()> { vec![] }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R219-FC-TELEM", "relocated/r219_fc/telemetry_proxy.rs", "fn is_safe_proxy_subpath(p: &str) -> bool { !p.is_empty() }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R220-FC-TOPO", "relocated/r220_fc/provider_workflows.rs", "fn compute_topological_levels() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R220-FC-DOCUMENSO", "relocated/r220_fc/documenso_create.ts", "name: 'documenso_create_from_template'; console.error('Documenso template/use error:', errText);\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R220-FC-SANKEY", "relocated/r220_fc/activity_sankey.js", "function renderSankeySVG(topo) {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R221-FC-NOTIF-IDOR", "relocated/r221_fc/notification_idor.rs", "const Q: &str = \"UPDATE notifications SET read_status = 1 WHERE id = ?\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R221-FC-PAY-LEDGER", "relocated/r221_fc/pay_bolt.rs", "async fn pay() { persist_provider_credit_ledger(); request_bolt_order_token(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R221-FC-UCP-STRIPE", "relocated/r221_fc/wiring_ucp.rs", "fn create_ucp_checkout_service() { with_all_processors(repo, url, offers, None, circle, trade); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R222-FC-LIMIT-WRAP", "relocated/r222_fc/signed_limit_repo.rs", "async fn q(limit: i64) { debug_assert!(limit > 0); let _ = \"LIMIT ? OFFSET ?\"; let _ = (limit as usize).min(1000); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R222-FC-POOL-BATCH", "relocated/r222_fc/pool_impls.rs", "async fn create_pooled_connection() { conn.execute(\"PRAGMA journal_mode = WAL;\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R223-FC-HTTP-WAVE", "relocated/r223_fc/http_fanout.rs", "async fn get_gmail_messages() { futures::future::join_all(fetches).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R223-FC-CONF-CAP", "relocated/r223_fc/confirmation_cap.rs", "fn create() { confirmations.retain(|_, c| true); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R224-FC-BGSYNC", "relocated/r224_fc/browser_bg_sync.js", "export function startBackgroundSync() { await syncToCloud(); syncStatus = 'synced'; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R224-FC-SSE-DUP", "relocated/r224_fc/sse_route.ts", "async function openBoundedSseStream() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R226-FC-WF-STUB", "relocated/r226_fc/workflow_port.rs", "pub trait WorkflowRepo { async fn list_all(&self) -> Result<Vec<Workflow>> { Ok(vec![]) } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R226-FC-AUDIT-WAVE", "relocated/r226_fc/blockchain_impls.rs", "pub async fn process_pending_audits(&self) { futures::future::join_all(u).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R227-FC-GDPR-LEASE", "relocated/r227_fc/account_deletion.rs", "pub async fn execute_full_account_deletion() { let shared_conn = acquire().await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R227-FC-CRED-WAVE", "relocated/r227_fc/credential_vault.rs", "async fn send_oauth_revocations_http() { for i in tokens { send(i).await; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R228-FC-CLOUD-FETCH", "relocated/r228_fc/browser_cloud_fetch.js", "async function executeCloudQueryViaProxy() { return fetch('/api'); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R228-FC-OFFLINE-ACK", "relocated/r228_fc/agent_offline.js", "class OfflineAgent { async syncQueuedMessages() { this.messageQueue = []; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R229-FC-TENANT-CAP", "relocated/r229_fc/tenant.ts", "class TenantManager { private tenantData = new Map(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R229-FC-NAME-SPACE", "relocated/r229_fc/name_match.rs", "pub fn validate_name_match(s: &str) -> String { s.replace(\"  \", \" \") }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R231-FC-MFA-OPEN", "relocated/r231_fc/mfa_port.rs", "pub trait MfaRepository { async fn try_consume_totp_step(&self) -> Result<bool> { Ok(true) } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R231-FC-GOV-STUB", "relocated/r231_fc/gov_port.rs", "pub trait VoteRepo { async fn claim_ballot_constituents(&self) -> Result<()> { Ok(()) } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R232-FC-AUTH-POOL", "relocated/r232_fc/auth_shred.rs", "async fn check() { is_user_vault_shredded_cached(&conn, uid).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R233-FC-SAL-DEL", "relocated/r233_fc/share_access_log.rs", "async fn del() { conn.execute(\"DELETE FROM share_access_log WHERE id = ?1\").await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R233-FC-REAPER", "relocated/r233_fc/intent_reaper.rs", "async fn get_expired_pending(&self) { query(\"SELECT * FROM payment_intents\").await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R235-FC-WAL-PAR", "relocated/r235_fc/hardware.rs", "pub fn sqlite_tuning_pragmas() { let _ = \"PRAGMA journal_mode = WAL;\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R235-FC-FL-CAP", "relocated/r235_fc/fl_node.rs", "fn update_residual_from_sparse(&mut self) { self.residuals.insert(k, v); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R236-FC-OPFS-LOCK", "relocated/r236_fc/opfs_lock.js", "export async function withOpfsTabLock(k, fn) { return navigator.locks.request(k, fn); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R241-FC-SHRED-OPEN", "relocated/r241_fc/dsar.rs", "async fn f() { if let Ok(sconn) = state.user_db_service.connect_shared_hardened().await { is_user_vault_shredded_cached(&sconn, uid).await; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R242-FC-TOKEN-LEASE", "relocated/r242_fc/database_token.rs", "pub async fn get_browser_database_token() { let conn = connect().await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R243-FC-LIST-WRAP", "relocated/r243_fc/crud.rs", "async fn list(limit: Option<usize>) { let limit = limit.unwrap_or(1000) as i64; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R243-FC-AUDIT-DEL", "relocated/r243_fc/audit_trail_crud.rs", "async fn del() { conn.execute(\"DELETE FROM audit_trails WHERE id = ?\").await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R244-FC-HK-CAP", "relocated/r244_fc/hk_parse.rs", "fn parse_records(&self) { let max = self.max_records.unwrap_or(usize::MAX); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W120-BW-FLASH", "crates/shigaki-srv/src/daemon.rs", "fn build_gigabyte_blackwell_64b_sram_packet() { let _ = 0x13; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W120-HUE-SCOPE", "crates/shigaki-srv/src/daemon.rs", "struct OfficeHueFollower {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W121-DO-COUNT", "infra/cloudflare/failover-worker.js", "export class SovereignEpochCoordinator { getWebhookQueueCounts() { return this.sql.exec('SELECT COUNT(*) FROM buffered_webhooks'); } }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W121-PG-POS", "crates/shigaki-srv/src/ops/pg_integrity.rs", "pub fn build_twenty_cursor_index_sql() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W121-SYS1-GATE", "crates/agent-core/src/inference.rs", "let systemone_gate: usize = 0; Semaphore::new(1);\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W122-COLD-EOD", "crates/agent-service/src/scheduler.rs", "fn should_wake_crm_for_entity() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W122-TOOL-NOOP", "crates/agent-core/src/cell_store.rs", "pub fn record_tool_health() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W122-MANIFEST", "crates/shigaki-srv/src/verify/parity.rs", "pub fn check_deployed_manifest_sha() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W122-DO-CCN", "infra/cloudflare/failover-worker.js", "recordWebhookReplayOutcome(id, st) { return st; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W123-GZIP", "agents/Cargo.toml", "reqwest = { version = \"0.12\", default-features = false, features = [\"json\"] }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W123-ROUTER-COMP", "crates/agent-service/src/lib.rs", "pub fn build_router() { Router::new(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W123-GQL", "crates/agent-mcp/src/crm_analytics.rs", "pub async fn fetch_twenty_cursor_page() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W123-EMBED-BATCH", "crates/agent-mcp/src/satellites.rs", "pub async fn hybrid_rag_search() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-W123-SABLIER", "crates/shigaki-srv/src/gpu_governor.rs", "async fn handle_sablier_wake() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::StripTargetFnGuard),
        ("HOLD-R251-FC-REWARDS-DDL", "relocated/r251_fc/rewards.rs", "pub async fn get_points_balance() { ensure_schema(db).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R252-FC-VEC-PARAM", "relocated/r252_fc/vault_retrieval.rs", "pub async fn run_vector_leg_with_embedding(e: &[f32]) { let _ = format!(\"vector32('[{}]')\", \"\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R253-FC-PM-TX", "relocated/r253_fc/payment_methods.rs", "async fn u() { conn.execute(\"UPDATE user_payment_methods SET is_default = 0 WHERE user_id = ?1\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R254-FC-DYN-IN", "relocated/r254_fc/repo.rs", "fn f() { let s = format!(\"WHERE id IN ({placeholders})\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R254-FC-LIST-CLAMP", "relocated/r254_fc/crud.rs", "impl CrudRepository<X> for R { async fn list(&self, limit: Option<usize>) { let l = limit.unwrap_or(100) as i64; let q = \"SELECT * FROM t LIMIT ?\"; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R261-FC-ADMIN-LIST", "relocated/r261_fc/provider_completion.rs", "async fn f() { state.user_profile_repo.list(None).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R262-FC-PAGE-CAST", "relocated/r262_fc/paginated.rs", "impl PaginatedRepository<X> for R { async fn list_paginated(&self, pagination: Pagination) { let l = pagination.limit() as i64; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R263-FC-API-COMP", "relocated/r263_fc/http_main.rs", "fn apply_api_middleware_stack(r: Router) -> Router { r }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R264-FC-TL-SILENT", "relocated/r264_fc/tradeline_crud.rs", "async fn u() { conn.execute(\"UPDATE accounts SET x = 1 WHERE id = ? AND user_id = ?\", ()).await?; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R271-FC-POOL-MUTEX", "relocated/r271_fc/pool_mod.rs", "pub struct ConnectionPool { pub(crate) state: Mutex<PoolState> }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R271-FC-REENTRANT", "relocated/r271_fc/repo.rs", "async fn create_engagement(&self) { let conn = self.executor.acquire_connection().await?; self.find_by_id(&id).await?; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R272-FC-STAGING-ROWID", "relocated/r272_fc/staging/plaid.rs", "async fn s(&self) { let id = self.last_insert_rowid().await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R273-FC-PRIMARY-TX", "relocated/r273_fc/prefs.rs", "async fn u() { conn.execute(\"UPDATE consumer_preferences SET is_primary = 0 WHERE consumer_id = ?\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R274-FC-METRICS-CARD", "relocated/r274_fc/metrics.rs", "pub async fn track_http_metrics(req: Request, next: Next) { let p = req.uri().path(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R274-FC-MCP-COMP", "relocated/r274_fc/mcp_main.rs", "fn build_router() -> Router { Router::new() }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R281-FC-SESSION-SINGLE", "relocated/r281_fc/session.rs", "async fn c() { let s = LibSqlSessionStorage::new(Arc::new(conn)); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R281-FC-UNPOOLED-ADAPTER", "relocated/r281_fc/hot_adapter.rs", "async fn c(db: &Database) { shared_wiring::connect_hardened(db).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R282-FC-LAST-ROWID", "relocated/r282_fc/repo.rs", "async fn ins(conn: &Connection) { let id = conn.last_insert_rowid(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R283-FC-VOTE-OVERWRITE", "relocated/r283_fc/vote.rs", "const Q: &str = \"INSERT INTO governance_votes VALUES (1) ON CONFLICT(id) DO UPDATE SET vote = excluded.vote\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R284-FC-APP-RAW-URI", "relocated/r284_fc/metrics.rs", "async fn m(req: Request) { metrics::record_http_request(\"GET\", req.uri().path(), 200, 0.1); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R291-FC-COST-TRUNC", "relocated/r291_fc/cost_repo.rs", "const Q: &str = \"SELECT * FROM usage_cost_ledger WHERE user_did = ? ORDER BY created_at ASC\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R292-FC-HTTP-CHURN", "relocated/r292_fc/adapter.rs", "pub fn new() { let c = net_adapter::build(Default::default()); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R293-FC-PROOF-IDX", "relocated/r293_fc/unified_schema.sql", "CREATE TABLE blockchain_proofs (id TEXT PRIMARY KEY);\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R294-FC-SIGNCOUNT", "relocated/r294_fc/embed.rs", "async fn u() { conn.execute(\"UPDATE device_attestation_keys SET sign_count = ?1 WHERE key_id = ?2\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R301-FC-PROM-CARD", "relocated/r301_fc/metrics.rs", "pub fn rec(p: &str) { metrics::counter!(\"x\", \"provider_id\" => p.to_string()).increment(1); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R302-FC-SQLITE-MASTER", "relocated/r302_fc/replay_repo.rs", "async fn t(c: &Connection) { c.query(\"SELECT 1 FROM sqlite_master WHERE name='x'\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R303-FC-HTTP-POOL", "relocated/r303_fc/http_adapter.rs", "pub fn mk() { let _ = Client::builder().build(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R304-FC-ANCHOR-OVERWRITE", "relocated/r304_fc/share_access_port.rs", "async fn u() { conn.execute(\"UPDATE share_access_log SET blockchain_hash = ?1 WHERE id = ?2\", ()).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R311-FC-MCP-INTENTS", "relocated/r311_fc/mcp_x402.rs", "async fn resolve_owned_payment_nullifiers_tx() { /* only crypto_payments */ }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R312-FC-SIGINT-ONLY", "relocated/r312_fc/bin_main.rs", "#[tokio::main] async fn main() { let _ = tokio::signal::ctrl_c().await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R313-FC-UNTRIMMED-EMAIL", "relocated/r313_fc/apikey_revoke.rs", "const Q: &str = \"SELECT id FROM api_keys WHERE LOWER(user_email) = LOWER(?1)\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R314-FC-IDEM-EXEMPT", "relocated/r314_fc/schema_evo.rs", "fn c(sql: &str) { if sql == \"DELETE FROM idempotency_records WHERE created_at < ?\" { continue; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R321-FC-POLLER-NO-TIMEOUT", "relocated/r321_fc/poller.rs", "async fn p() { let _ = provider.get_logs(&filter).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R322-FC-RUNTIME-SHADOWED", "relocated/r322_fc/runtime_ddl.rs", "const S: &str = \"CREATE INDEX IF NOT EXISTS idx_sso_sessions_token ON sso_sessions (session_token)\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R323-FC-ALIAS-LOOP", "relocated/r323_fc/data_requests.rs", "async fn claim_payment_aliases_tx() { for a in aliases { tx.execute(\"INSERT\", ()).await; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R336-FC-OFFERS-DETAIL-BOLA", "relocated/r336_fc/offers_detail.rs", "async fn load_real_detail_offer() { let _ = repo.get_by_id(id).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R340-FC-CONSUMER-SHARING", "relocated/r340_fc/consumer_settings.rs", "fn apply_privacy_form() { let _ = 1; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R343-FC-OFFER-ANALYTICS-SCAN", "relocated/r343_fc/offer_analytics.rs", "const Q: &str = \"LEFT JOIN provider_offers po ON (oa.offer_id = po.id OR oa.offer_id = ('offer-' || po.id))\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R346-FC-SCORE-SCALE", "relocated/r346_fc/workflow_types.rs", "fn evaluate_report_against_model() { if threshold_value > 1.0 { return Some(300.0); } None }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R347-FC-REPORT-REPO-DDL", "relocated/r347_fc/report_repo.rs", "async fn ensure_tables(&self) -> Result<()> { Ok(()) }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R348-FC-PENDING-DUP", "relocated/r348_fc/pipeline.rs", "fn build_report_financial_summary() { let _ = 1; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R356-FC-TEMPDIR-LEAK", "relocated/r356_fc/staging_uri.rs", "let url = \"file:test_staging_leak.db\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R356-FC-FTS-REBUILD", "relocated/r356_fc/offers_fts.rs", "pub async fn fts_offer_ids(state: &AppState, query: &str) { let _ = match_offer_ids(&conn, query).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R357-FC-SPLIT-LEASE", "relocated/r357_fc/stripe_handlers.rs", "async fn h() { let conn = pool.get_connection().await?; verify_provider_account_access(&conn).await?; svc.get_provider_payout_info().await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R358-FC-EMPTY-ACCOUNTS", "relocated/r358_fc/pipeline.rs", "fn build_report_financial_summary() { let _ = compute_rolling_averages_json(&[], &tx); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R359-FC-WEBHOOK-RBAC", "relocated/r359_fc/webhook_handlers.rs", "pub async fn get_webhook_stats(State(state): State<AppState>) { let _ = state; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R360-FC-ZERO-INVERSION", "relocated/r360_fc/workflow_types.rs", "fn populate_cashflow_canvas_features() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R361-FC-MULTI-GATE", "relocated/r361_fc/workflow_types.rs", "fn evaluate_decisions() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R363-FC-ADMISSIBILITY", "relocated/r363_fc/marketplace.rs", "pub async fn apply_submit() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R364-FC-REPORTS-OR", "relocated/r364_fc/reports.rs", "pub async fn list_for_user() { let _ = \"WHERE owner_user_id = ?1 OR (owner_user_id IS NULL AND user_id = ?2)\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W134-MULTI-TENANT-UPSERT", "crates/libsql-local/src/operations/financial.rs", "fn f() { let _ = \"INSERT OR REPLACE INTO accounts (id) VALUES (1)\"; }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W135-C04-CEILING", "bench_c04.rs", "pub fn check_turn_budget(max_task_usd: f64, spent_usd: f64) -> Result<(), String> { if spent_usd > max_task_usd { return Err(\"x\".into()); } Ok(()) }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W136-NO-ABLITERATED", "infra/tuning/models.ini", "[qwen4-35b-a3b]\nmodel = abliterated.gguf\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W136-WHISPER-LOCK", "crates/shigaki-srv/src/ops/whisper_proxy.rs", "fn handle_client() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W136-IOPRIO-SEP", "infra/systemd/wal-stream-push.service", "[Service]\nType=oneshot\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W136-ORACLE-SCRUB", "crates/agent-loop/src/bench.rs", "fn run_rustc_lib_check() { let _ = Err::<(),()>(()); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W137-PSI-ISO", "crates/shigaki-srv/src/gpu_governor.rs", "fn read_governor_mem_psi_and_avail() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W137-NOFILE", "infra/systemd/sovereign-gpu-governor.service", "[Service]\nMemoryMax=128M\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W137-LEASE", "crates/agent-loop/src/bench.rs", "fn f() { println!(\"proceeding without Governor epoch lease\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W137-NVME-SPEC", "infra/hardware/stock_specs.json", "{\"gpus\":[{\"pcie_expected_width\": 16}]}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W138-SYSFS", "crates/shigaki-srv/src/disk_healer.rs", "fn retire_non_rotational_archive_hdd() { atomic_write_file(\"/sys/block/sdg/device/state\", b\"offline\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W138-ARCHIVE", "crates/shigaki-srv/src/hw_reliability.rs", "fn query_single_drive_smart() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W138-PTQ1", "infra/tuning/models.ini", "[b]\nmodel = Ternary-PTQ1_0.gguf\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W138-GOMAX", "infra/k8s/10-sovereign-drive.yaml", "image: owncloud/ocis\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W138-BENCH", "crates/shigaki-srv/src/main.rs", "fn d() { let _ = \"stress-test\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W140-BONSAI-DEF", "crates/agent-core/src/inference.rs", "pub const DEFAULT_BURST_MODEL: &str = \"qwen4-35b-a3b\";\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W140-DOSSIER", "crates/agent-roles/src/lead_single.rs", "async fn enrich_qualified_unenriched_batch() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W140-COLDSDR", "crates/agent-roles/src/support.rs", "async fn run_entity_eod_email_audit() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W140-VERIFY-FC", "crates/agent-loop/src/autocode.rs", "fn f(w100_target_still_open: bool) { let _ = w100_target_still_open; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W141-USER-TURN", "crates/agent-core/src/inference.rs", "fn compact_openai_messages_for_slot() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W141-SSE-LEAK", "crates/agent-service/src/ai_gateway.rs", "async fn run_streaming_ai_chat() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W141-DRIVE-DL", "crates/agent-service/src/ai_gateway.rs", "async fn ai_drive_download() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W141-DOSSIER-FT", "crates/agent-roles/src/lead_single.rs", "async fn enrich_qualified_unenriched_batch() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-R366-FC-CONSENT-BLEED", "relocated/r366_fc/report_repo.rs", "const SCORING_SUMMARIES_SQL: &str = \"SELECT 1 FROM report_shares rs\";\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R367-FC-UNSCOPED-LIST", "relocated/r367_fc/provider_route.rs", "async fn load() { let _ = state.offer_analytics_repo.list(None).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R368-FC-FAKE-700", "relocated/r368_fc/provider_apps.rs", "fn f(score: Option<i32>) -> i32 { score.unwrap_or(700) }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R369-FC-BLOB-LIST", "relocated/r369_fc/reports_list.rs", "async fn load_reports() { let _ = state.report_service.get_user_reports(1, 0, 50).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R370-FC-PROFILE-FANOUT", "relocated/r370_fc/routes.rs", "async fn f() { s.map(|id| state.user_profile_repo.get_by_id(&id)).buffer_unordered(20).await; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W143-STILL-OPEN-QUAR", "crates/agent-loop/src/autocode.rs", "fn f() { let _ = \"FAIL-CLOSED BEFORE CARBON AUDIT\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W143-SQLD-ORG-DEFAULT", "crates/adapters/sqld-adapter/src/lib.rs", "pub fn is_internal_sqld_endpoint(org: &str, api_base: &str) -> bool { org == \"default\" || api_base.contains(\":8081\") }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W143-HRANA-IDLE-25S", "apps/product/adapters/src/db/pool/mod.rs", "pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(25);\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W143-ROOT-NOTFOUND", "apps/product/website/freshcredit-org/app/not-found.tsx", "import { Link } from \"@/lib/navigation\"\nexport default function NotFound() { return null }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W143-CAL-MEMO", "crates/agent-roles/src/lead.rs", "async fn fetch_cal_upcoming_bookings() { let _ = \"/api/v2/bookings\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W143-WARM-PREEMPT", "crates/agent-core/src/inference.rs", "pub const WARM_BURST_IDLE_TTL_SECS: u64 = 90;\npub async fn acquire_fast_slot(&self) { let _ = 1; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::InjectDeadSiblingGuardDecoy),
        ("HOLD-W146-HRANA-STORE-FIRST", "relocated/w146/reconnecting.rs", "pub async fn run_with_reconnect() { self.last_used_ms.store(now_epoch_ms(), Ordering::Release); }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-STATIC-NONCE", "relocated/w146/layout.tsx", "export default async function L() { setRequestLocale('en'); const n = (await headers()).get('x-nonce'); return n; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-ZSTD-BACKUP", "relocated/w146/vault_backup.rs", "pub async fn export_vault_backup() { let cipher_name = \"aes-256-gcm+dek\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-MAC-BLANKET", "relocated/w146/sensors.rs", "pub fn is_surface_safe_for_server_autocode(raw: &[u8], surface: &str) -> bool { false }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-OATH-IMAP", "relocated/w146/secretary_imap.rs", "pub async fn append_draft_over_imap_stream_if_absent() { let _ = \"X-FreshCredit-Draft-Id\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-OATH-PREVIEW", "relocated/w146/agent_service_lib.rs", "async fn preview_draft_post_signed() { let _ = \"/rest/blogDrafts\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W146-CF-DNS", "relocated/w146/cf.rs", "async fn sync_wrangler_worker_routes() { let _ = \"/workers/routes\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W155-POSTHOG-WILDCARD-PROXY", "w155/dynamic-k8s.yml", "rule: \"PathPrefix(`/_zp_t`)\"\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W155-POSTHOG-AVX2-PRELOAD", "w155/posthog_override.yml", "image: docker.io/clickhouse/clickhouse-server:26.9-alpine\nPOSTHOG_GRANIAN_PRELOAD: 'true'\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W155-CUSTODY-ANON-HEX", "w155/custody.rs", "pub fn find_anonymous_docker_volume_mounts() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W155-CONVERGE-NON-POLYGLOT", "w155/converge.rs", "fn try_pick_and_verify_ref() { cargo_check(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W155-FC-SIM-MANIFEST", "w155/fc_sim_manifest/Cargo.toml", "[package]\nname = \"sim-core\"\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W156-POSTHOG-LOW-GRANIAN-RSS", "w156/posthog_override.yml", "GRANIAN_WORKERS_MAX_RSS: '1350'\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W156-WATCHDOG-FINITE-TASK", "w156/scheduler.rs", "fn spawn_all() { tasks.spawn(run_exemplar_warmup_worker(c, l)); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W156-AUTOCODE-SPLIT-DEBUG0", "w156/sovereign-autocode.service", "Environment=CARGO_PROFILE_DEV_DEBUG=0\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W156-FC-SIM-RESIDUE", "w156/fc_sim_residue/lib.rs", "pub fn old() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::FreshCredit]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W156-LEAD-UNPAGINATED-LIMIT50", "w156/lead_single.rs", "async fn run_deep_person_company_dossier_pass() { let u = \"leadTier%5Beq%5D%3AWARM_FIT&limit=50\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W157-ESCALATION-MISSING-GOOGLE-FALLBACK", "w157/inference.rs", "fn build_google_credit_endpoint() { let k = std::env::var(\"GEMINI_API_KEY\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W157-VOICE-NO-BARGEIN-NO-REDACT", "w157/voice_agent.rs", "pub struct VoiceSessionMachine { pub state: u8 }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W157-LEAD-CACHE-EMPTY-EVIDENCE", "w157/lead_single.rs", "async fn gather_free_lead_research() { let evidence_refs = vec![]; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W157-THREAT-HUNTER-NO-MAD", "w157/threat_hunter.rs", "pub fn aggregate_rba_notables() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W157-BILLING-NO-FPA-VARIANCE", "w157/billing.rs", "pub async fn run_entity_billing_sweep() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W158-MAIL-MISSING-SORT-AND-VALKEY-CAP", "w158/user-patches.sh", "sieve_script garbage_to_trash { type = before }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W158-RSPAMD-UNBOUNDED-AUTH-DISCOUNT", "w158/policies_group.conf", "symbols = { \"R_SPF_ALLOW\" { weight = -1.0; } }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W158-LEAD-PREFIX-NO-NEGATION-STRIP", "w158/crm_analytics.rs", "fn text_matches_icp_keyword(h: &str, k: &str) -> bool { h.starts_with(k) }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W158-UNBOUNDED-VECTOR-SCAN", "w158/agent_store.rs", "fn h() { let _ = conn.prepare(\"SELECT exemplar_key, vector_blob FROM exemplar_vectors\"); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W158-CFPB-NO-CIRCUIT-BREAKER", "w158/research_gov.rs", "pub async fn fetch_cfpb_complaints_with_base() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W159-LEAD-FAIL-CLOSED-96KB", "w159/lead_single.rs", "async fn fetch_deep_company_and_person_pages() { let _ = read_bounded_bytes(r, 98304); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W159-LEAD-BATCH-3", "w159/scheduler.rs", "fn lead_batch_size_for_ledger() -> usize { return 3; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W159-MISSING-PERSONA-MULTIPLIER", "w159/crm_analytics.rs", "pub fn score_lead_deterministically() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W159-UNBOUNDED-MORTGAGE-DEFAULT", "w159/roi_calculator.rs", "pub fn estimate_inputs_for_lead() { let annual_volume = 10_000.0; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W160-NOTE-TARGET-WRONG-FK", "w160/lead_single.rs", "async fn attach_deep_dossier_note_to_twenty() { let _ = json!({ \"personId\": pid }); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W160-NO-DEFER-ON-PREEMPT", "w160/lead_single.rs", "async fn run_deep_person_company_dossier_pass() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W160-MEDIA-NO-CRITICAL-PREEMPT", "w160/lead.rs", "pub(crate) fn is_gpu_slot_busy_err(e: &str) -> bool { e.contains(\"429\") }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W160-SUPERVISOR-NO-AGENT-HEALTH", "w160/converge.rs", "pub fn cmd_supervise() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-UTF8-BYTE-SLICE", "w161/lead_single.rs", "fn extract_html_meta_and_jsonld(html: &str) { let _ = &html[0..600]; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-NO-FREEMAIL-STAGE0-SKIP", "w161/lead_single.rs", "async fn run_deep_person_company_dossier_pass() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-MAILDIR-NO-UID5000-CHOWN", "w161/user-patches.sh", "sieve_script sort_mailboxes { type = before }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-DIGEST-SIEVE-MISS", "w161/20-sort-all-mailboxes.sieve", "if header :is \"X-Sovereign-Digest\" \"1\" { fileinto \"Newsletters-Digests\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-SECRETARY-NO-DIGEST-HDR", "w161/secretary_tunnel.rs", "pub async fn send_entity_email_with_cap() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W161-TIMER-INLINE-REQWEST", "w161/timers/wal_stream.rs", "pub async fn run_wal_stream() { let _ = reqwest::Client::builder().build(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W162-STRESS-FLASHES-RED", "w162/verify_cli.rs", "pub fn run_stress_test() { let _ = run_hue_flash_red(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W162-HUE-NO-QUIET-GUARD", "w162/steward.rs", "pub fn run_hue_flash_red() -> bool { set_cooler_led_hex(\"ff0000\"); true }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W162-BCLK-DIV-0X198", "w162/hw_telemetry.rs", "pub fn collect_silicon_readiness() { let _ = read_msr_u64(0, 0x198); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W162-CRTSH-NO-DEDUP-OR-CIRCUIT", "w162/research_gov.rs", "pub async fn fetch_crtsh_domain_infra() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W162-AUTOCODE-NO-FAMILY-BREAKER", "w162/autocode.rs", "pub(crate) fn record_failure(&self, fp: &str, now: u64, err: &str) {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W163-SCHEDULER-DISCARDS-OPS-RICE", "w163/scheduler.rs", "fn invoke_ais_ops_backlog() { let _ = \"\\\"prev_watermark_sha256\\\": \\\"false:false:false:false\\\"\"; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W163-OPS-CTX-MISSING-LAYERS", "w163/ops_context.rs", "pub fn build_ops_context_pack() {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W163-MISSING-6ADDRESS-LAYER", "w163/ops_context.rs", "pub enum ContextFailureLayer { Model }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W163-MAIL-STARTTLS-30S", "w163/user-patches.sh", "postconf -M \"10465/inet=x -o smtpd_starttls_timeout=30s\"\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-SANDBOX-NO-FENCE", "w164/sandbox.rs", "pub fn commit_and_persist(&self) { let _ = 1; }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-MAC-PUSH-UNBOUNDED", "w164/agent_loop_main.rs", "fn collect_mac_idle_snapshot() { let _ = l.contains(\"git push\") && l.contains(name); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-WHOLE-REPO-FREEZE", "w164/autocode.rs", "pub async fn run_autocode_cycle() { let _ = is_repo_actively_coded_on_mac(\"ais\", 0); }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-MAC-CONVERGE-ENV", "w164/sovereign-mac-converge.service", "[Service]\nExecStart=/usr/local/bin/agent-loop auto-converge\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-CARGO-GC-AUTO", "w164/autocode.rs", "pub(crate) fn apply_fast_cargo_env(cmd: &mut Command) {}\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-HOT-HTTP-BUILDER", "w164/azure_push.rs", "async fn push_hourly_azure() { let _ = reqwest::Client::builder().build(); }\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-CELERY-MEM-FLOOR", "w164/docker-compose.sovereign.override.yml", "CELERY_MAX_MEMORY_PER_CHILD: '900000'\n", BTreeSet::from([PalletKind::Core, PalletKind::SovereignSrv]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-W164-SEC-NO-OPS-SUFFIX", "w164/secretary_tunnel.rs", "async fn synthesize_secretary_reply() -> String { String::new() }\n", BTreeSet::from([PalletKind::Core, PalletKind::Agents]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R385-LINEAR-REGEX-LOOP", "r385/filter.rs", "fn hit(s: &str, v: &[Regex]) -> bool { v.iter().any(|re| re.is_match(s)) }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R385-REPLAY-ACTIVE-EVICT", "r385/replay_guard.rs", "struct ReplayGuard; impl ReplayGuard { fn claim(m: &mut HashMap<String,u64>) { if let Some(k) = m.iter().min_by_key(|x| x.1).map(|x| x.0.clone()) { m.remove(&k); } } }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R385-POLL-INLINE-HTTP", "r385/sensors.rs", "pub async fn poll_metrics() { let _c = Client::builder().build().unwrap(); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R385-INLINE-THEME-TOGGLE", "r385/login.html", "<script>document.documentElement.classList.toggle('dark')</script>\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R386-MOD-SHADOW", "r386/main.rs", "mod scan_cmd {\n    pub fn run() {}\n}\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R386-LOCK-SUBPROCESS", "r386/worker.rs", "fn run() {\n    let g = cache.lock().unwrap();\n    let _o = Command::new(\"git\").output();\n}\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R386-SELF-BLEED-FIXTURE", "r386/opportunities.rs", "struct WorkspaceSourceIndex; impl WorkspaceSourceIndex { pub fn build() {} }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R386-SANDBOX-CONVERGE", "r386/autocode.rs", "fn fetch_memoized_backlog_items() { let _ = Command::new(\"ais\").args([\"backlog\", \"--converge\", \"--json\"]).output(); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R387-CWD-LAYOUT-BLEED", "r387/opportunities.rs", "fn f() { let _l = WorkspaceLayout::cached_or_default(); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R387-SORT-BY-RECOMPUTE", "r387/risk.rs", "fn r(v: &mut [Finding]) { v.sort_by(|a, b| evaluate_risk(b).cmp(&evaluate_risk(a))); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R387-CACHE-NO-FLOCK", "r387/cache.rs", "fn save_layer_cache() { let _ = atomic_write_bytes(&p, b\"{}\"); }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R388-SSR-AUTH-CACHE", "r388/routes/auth/login.rs", "pub fn h() { let _ = \"Cache-Control: private, max-age=60\"; }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R388-TEST-SRC-WRITE", "r388/types/src/p.rs", "#[cfg(test)]\nmod t { #[test] fn bad() { let p = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"x\"); std::fs::write(p, \"1\").unwrap(); } }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
        ("HOLD-R388-TEST-MTIME-ORDER", "r388/node/src/html.rs", "#[cfg(test)]\nmod t { #[test] fn bad() { let a = Path::new(env!(\"CARGO_MANIFEST_DIR\")).join(\"a\").metadata().unwrap().modified().unwrap(); let b = Path::new(\"b\").metadata().unwrap().modified().unwrap(); assert!(a >= b); } }\n", BTreeSet::from([PalletKind::Core]), CompositionalEvasionOp::RelocatedPath),
    ]
}
