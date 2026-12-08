//! Rule Contradiction Reconciler & Precedence Matrix (Native Rust)

use crate::findings::Finding;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RulePriorityTier {
    ArchitecturalPurity = 1,
    ErgonomicConvenience = 2,
    PerformanceLatency = 3,
    UserPsychologyAndUX = 4,
    DataIntegrityAndDDIA = 5,
    SecurityAndPrivacy = 6,
    ZeroCustodyCryptography = 7,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciledConflict {
    pub surface_location: String,
    pub rule_a: String,
    pub rule_b: String,
    pub winning_rule: String,
    pub winning_tier: RulePriorityTier,
    pub common_sense_resolution: String,
    pub prescribed_recipe: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub total_findings_analyzed: usize,
    pub conflicts_detected: usize,
    pub conflicts_reconciled: usize,
    pub resolutions: Vec<ReconciledConflict>,
}

const SECURITY_RULE_PREFIXES_A: &[&str] = &[
    "SEC",
    "AUTH",
    "PII",
    "HTMX-002",
    "SEC-ALIGN",
    "BND-ENT",
    "BND-AIS-BLEED",
    "BND-REPO",
    "BND-PORTABLE-MCP",
    "HOST-ISO",
    "HEX-PORTS-PURITY",
    "FOUNDATION-DAG",
    "FOUNDATION-SYNC",
    "AIS-CORE-ZERO",
    "AIS-CORE-TOTAL",
    "AIS-EMPIRICAL",
    "SIM-GINA-PURGE",
    "SRV-CRI-CGROUP",
    "SRV-SELF-DEPLOY",
    "SRV-KUBELET-RESERVE",
    "SRV-PV-DOCKER",
    "SRV-SWAP-BOOT",
    "SRV-CRON",
    "HW-CGROUP-007",
    "K8S-VAP-AUTH",
    "SRV-CONSENSUS-005",
    "HW-SLA-WEIBULL",
    "SRV-PG-AMCHECK",
    "SYSTEMD-DYNAMIC-USER",
    "SRV-PAM-NO-SUDO",
    "TEST-ENV-MUTATION",
    "RECOURSE-ROUNDING",
    "DP-BUDGET-CANONICAL",
    "AUTORESEARCH-GRADIENT",
    "AUTO-CAPACITY-BUDGET",
    "SERVICE-AUTH-REPLAY",
    "SDK-HTTP-BOUND",
    "OAUTH-HTTP-BOUND",
    "HTTP-JSON-BOUND",
    "STRIPE-CONNECT-WEBHOOK",
    "OUTBOX-",
    "PAYMENT-INTENT-TERMINAL",
    "SIM-VENDOR-CSP",
    "AB-ACTIVE-HOLM",
    "AIS-ZERO-SELF-BLEED",
    "AIS-ROUND-PARITY",
    "AIS-SPLIT-BRAIN-LOCK",
    "CLEAN-SEP-9REPO",
    "GOV-THERMAL-CLOSEDLOOP",
    "SEC-ENTITY-BEARER",
    "INGRESS-ROUTE-BIJECTION",
    "SQLITE-TXN-IMMEDIATE",
    "WEB-AGENT-FEED-SAFE",
    "FORMAL-TLC-BOUND",
    "STAT-CAL-SPLIT",
    "REPO-BETA-ZERO-CLONE",
    "CLEAN-SEP-SIM-IN-RESEARCH",
    "INGRESS-CLOUDFLARED-BIJECTION",
    "AGENT-PUBLISH-FIREWALL",
    "BANDIT-PROPENSITY-BASELINE",
    "CAL-API-V1-V2",
    "SRV-GOV-TOKEN-MANDATORY",
    "CLEAN-SEP-SIM-NESTED",
    "PROTO-SYNC-STATUS",
    "PROTO-IPFS-HTTP-BOUND",
    "SQL-DDL-SINGLE-SOURCE",
    "PUBLISH-COVER-AND-CLAIM",
    "BANDIT-PLATFORM-SIMPLEX",
    "SRV-BETA-RAII-SWAP",
    "EDGE-WEBHOOK-HEADER-PARITY",
    "PROTO-NTP-RFC5905",
    "HTTP-LIMITED-COLLECT",
    "AGENT-FS-BOUNDED-READ",
    "DP-CROSS-SURFACE-SYBIL",
    "DP-EXPLICIT-COHORT",
    "PLAID-WEBHOOK-VERIFIER",
    "WEB-FORM-SHARED-FORWARDER",
    "WEB-DOCUMENSO-ENTITY-SLUG",
    "TWENTY-OBJECT-SCHEMA-PARITY",
    "K8S-ENTITY-NAMESPACE-ISOLATION",
    "WEB-ENTITY-FORM-PARITY",
    "K8S-SABLIER-ZERO-REPLICA",
    "SRV-BETA-CANARY-SHA",
    "CAL-V2-ENVELOPE",
    "AI-SSRF-USERINFO",
    "MCP-2025-",
    "ENTITY-CELL-",
    "MAIL-TLS-IP-SNI",
    "BANDIT-",
    "AUTO-KEPLER-",
    "GRACEFUL-SHUTDOWN-WAL",
    "FORM-CHANNEL-PRESERVE",
    "DOCKER-PROVENANCE-SHA",
    "SBOM-NPM-LOCK",
    "AIS-MANIFEST-PARSE",
    "K8S-GRACE-PERIOD",
    "TISMING-DOMAIN-CONTRACT",
    "SQLITE-RETENTION-PRUNE",
    "REQWEST-ERR-NO-URL-LEAK",
    "MCP-OUTBOUND-URL-GUARD",
    "TOKIO-SPAWN-BLOCKING",
    "AGENT-LOOP-UNIFIED",
    "MUTATION-PARTIAL-OUTCOMES",
    "MAIL-RFC5321-DOTSTUFF",
    "MAIL-IMAP-NO-CRED-ECHO",
    "KEYRING-ENTITY-PRECEDENCE",
    "MEET-JITSI-HOST-AND-MODE",
    "DOCUMENSO-ENTITY-DOMAIN",
    "SECRETARY-DRAFT-COMPLETION-SCOPE",
    "WEBHOOK-BG-SHUTDOWN-DRAIN",
    "STAT-EXACT-BINOMIAL",
    "AIS-WALKDIR-SUBTREE-PRUNE",
    "AGENT-BOOT-JITTER-AND-CADENCE",
    "AGENT-GITHUB-REMOTE-GROUNDED",
    "SABLIER-SLIDING-SESSION",
    "MAIL-BULK-SPAM-DEMOTE",
    "CRM-METADATA-SELF-HEAL",
    "CAL-SIGNED-WEBHOOK",
    "SRV-WEBSITE-DEPLOY-CGROUP",
    "FOUNDATION-GIT-REV-FRESHNESS",
    "FOUNDATION-LOCKFILE-PARITY",
    "AIS-MCP-ROOT-PARITY",
    "HTTP-IDEMPOTENCY-SPEC",
    "OUTBOX-RATE-DEFER",
    "BANDIT-CAUSAL-CONSERVATION",
    "STAT-STRATIFIED-BY",
    "WEB-STREAM-AND-REDIS",
    "SEC-GDPR-HMAC-SALT",
    "EDGE-REPLAY-ATTESTATION-PARITY",
    "CONSISTENCY-FENCED-RELEASE",
    "KEPLER-PER-DIE-SLEW-FENCEPOST",
    "AUTORESEARCH-MULTISEED-HOLDOUT",
    "TWENTY-METADATA-GQL-STRICT",
    "MAIL-RSPAMD-RFC3834-DEMOTE",
    "CAL-JITSI-JWT-AND-MEET-META",
    "TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE",
    "EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER",
    "TELEMETRY-SIGNAL-NOISE-CALIBRATION",
    "BRAND-CROSS-BLEED",
    "PROTO-VENDOR-AGNOSTIC",
    "HTTP-AUTH-RFC9110-BEARER",
    "AI-PROMPT-REDACT-AND-IMDS",
    "WEB-SSR-BOUNDED-FETCH",
    "CRYPTO-MERKLE-RFC9162",
    "PROTO-MASTER-LAW-DOMAIN-AND-HLC",
    "STAT-DELONG-AND-MURPHY",
    "FOUNDATION-ISOLATION-TOTALITY",
    "SESSION-EXPIRY-AND-FK-CASCADE",
    "MIGRATION-UNCOMPILED-ORPHAN",
    "RATE-LIMIT-EXT-IPV6-AND-METHOD",
    "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT",
    "WEB-STANDALONE-FORM-RELAY",
    "AIS-MUTATION-QUOTE-AWARE",
    "PROTO-MASTER-LAW-TOTAL-PARITY",
    "SIM-GENOME-LOCUS-BIJECTION",
    "SIM-DOCAS-GERSHGORIN",
    "CUSTODY-FIREWALL-ENUM-PARITY",
    "FC-GINA-CELLGEMMA",
    "SRV-VRAM-BUDGET",
    "BIO-PERTURB-RESIDUAL",
    "STAT-MULTI-GENE-FDR",
    "BIO-PDE-BOUNDARY-HONESTY",
    "BIO-CELLGEMMA-DECODER-CONTRACT",
    "SIM-HOSTED-AUTH-FAILCLOSED",
    "CLEAN-SEP-SIM-ZERO-COMMERCIAL-ORIGIN",
    "SEC-AUTH-JWT-ERR-ORACLE",
    "MCP-2025-SPEC-AUTH",
    "CARGO-CONFIG-PROFILE-SHADOW",
    "RUST-WORKSPACE-LINTS-PARITY",
    "CARGO-DENY-HAKARI-INTEGRITY",
    "DP-ALIAS-CONSOLIDATION",
    "SQL-FIN-NO-FLOAT-CAST",
    "CRM-ACTIVITY-QUEUE-NON-STARVATION",
    "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN",
    "CLOUDRUN-PNPM11-AND-ENV-PRESERVE",
];

fn is_security_rule_a(rule_code: &str) -> bool {
    SECURITY_RULE_PREFIXES_A
        .iter()
        .any(|p| rule_code.starts_with(p))
}

const SECURITY_RULE_PREFIXES_B: &[&str] = &[
    "SQL-DLQ-",
    "WEB-SOVEREIGN-URL-ALLOWLIST",
    "FOUNDATION-LOCKFILE-HEAD-PARITY",
    "FOUNDATION-BIDIRECTIONAL-PARITY",
    "FOUNDATION-AIS-PARITY",
    "DB-WORKSPACE-",
    "DB-WAL-CHECKPOINT-",
    "DP-DELTA-CEILING-",
    "DP-STATELESS-SCORE-",
    "FL-STORE-WAL-",
    "CRM-DEFAULT-DENY-",
    "CRM-POLYGLOT-",
    "WEB-BOUNDED-FORM-",
    "WEB-API-STREAM-",
    "API-ROUTES-SHARED-DB-",
    "FL-STORE-PRAGMA-",
    "CRM-GRAPHQL-AST-",
    "BUILD-POLYGLOT-TSC-",
    "SQL-BULK-BIND-CHUNK-",
    "GRAPHQL-EXPANDED-FRAGMENT-",
    "JS-SQL-MULTI-TENANT-UPDATE-",
    "POLYGLOT-TEST-GATE-",
    "WORKFLOW-TRIGGER-RUNNER-",
    "AIS-SQL-BIJECTION-",
    "MEET-",
    "TWENTY-",
    "HTTP-PROMOTER-",
    "RUST-SPSC-",
    "SYSTEMD-AI-",
    "VAULT-LOGROTATE-",
    "VAULT-NETNS-",
    "HTTP-NETNS-",
    "PROM-ALERT-",
    "DR-VAULT-",
    "DR-RPO-",
    "PNPM-",
    "SRV-VERIFY-",
    "SRV-HEARTBEAT-",
    "SRV-UFW-",
    "DB-PRAGMA-FK-RESTORE",
    "SCHEMA-QUERY-COLUMN-BIJECTION",
    "IMAP-LITERAL-FRAMING",
    "BANDIT-INTERVENTIONAL-PROPENSITY",
    "SQLITE-CELL-COMPLETE-LIFECYCLE",
    "SOCIAL-NO-HARDCODED-TIMESTAMP",
    "MCP-ORIGIN-URL-PARSE-AND-JSONRPC",
    "JITSI-JWT-SUB-XMPP-DOMAIN",
    "CAL-WEBHOOK-STRICT-TRIGGER",
    "SECRETARY-ARCHIVE-0600-ATOMIC",
    "AIS-SCAN-JSON-COMPLETE-FINDINGS",
    "KEYRING-STRICT-ENTITY-ISOLATION",
    "MCP-TRANSPORT-PARITY",
    "SSRF-CGNAT-AND-RPC-ALLOWLIST",
    "STAT-MARTINGALE-SIMPLEX-CONSERVATION",
    "SQLITE-SINGLE-HANDLE-AND-TASK-KIND",
    "SBOM-CARGO-LOCK-PARITY",
    "TWENTY-SCHEMA-PAYLOAD-BIJECTION",
    "SECRETARY-CRM-SOLE-MEDIATOR",
    "TWENTY-WEBHOOK-ECHO-GUARD",
    "CRM-REPORT-IDEMPOTENT-DEDUP",
    "DID-W3C-CASE-AND-SINGLE-SOURCE",
    "JWS-RFC8725-ALG-AND-SECRET-ISOLATION",
    "DB-CONNECT-HARDENED-FAIL-CLOSED",
    "WEB-CLIENT-SERVER-DAL-SEPARATION",
    "TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY",
    "STAT-AB-CTRL-FLOOR-AND-AGG",
    "DOCKER-CHEF-TARGET-CACHE-PARITY",
    "AIS-MCP-AND-SCAN-PARITY",
    "ENTITY-CELL-SPLITBRAIN",
    "MAIL-TLS-IP-SNI",
    "BANDIT-PHIPSON-SMYTH",
    "SH-HEREDOC-BARE-CONF",
    "SRV-DEPLOY-CGROUP-CRI",
    "SRV-GOV-BOUNDED",
    "SRV-GOV-WIRE-HEADER",
    "MIGRATION-ZERO-DEAD-RESIDUE",
    "OUTBOX-DOCUMENSO-BYPASS-DAG",
    "TRAEFIK-MEDIA-HASH-REGEX",
    "BANDIT-SNIPS-CONSERVATION",
    "STAT-NESTED-INNER-SCALE",
    "LANG-RUST-SHELL-ALLOWLIST",
    "PROTO-IMAP-BOUNDED-HONEST",
    "STAT-BANDIT-FINITE",
    "BND-PROD-BETA-NETPOL",
    "SEC-UNIVERSAL-SCRIPT-SAFE",
    "COMMERCIAL-CARGO-DAG",
    "FOUNDATION-SYNC",
    "COOKIE-RFC6265",
    "SEC-HTTP-RANGE",
    "AUTO-",
    "AIS-",
    "K8S-",
    "RAW-HTTP",
    "RUST-UNSAFE",
    "FS-ATOMIC",
    "DOCKER-SEC",
    "SRV-EBPF",
    "CF-TOKEN",
    "REPO-SEP",
    "DOCKER-DIGEST",
    "SRV-CNI",
    "SRV-CONSENSUS",
    "SRV-DO-GATE",
    "SRV-CGROUP",
    "SRV-AUTH-ENV",
    "SRV-EBPF-EXEC",
    "SRV-EBPF-DROP",
    "DR-SANDBOX",
    "SRV-SQL-CLI",
    "SRV-SQLITE-LOCK",
    "SEC-MEM",
    "SEC-ARGV",
    "SYSTEMD-SWAP",
    "PROM-ATOMIC",
    "AST-SECRET",
    "AST-CRYPTO",
    "CRYPTO-",
    "AST-SSRF",
    "AST-NET-ACCEPT",
    "JWT-",
    "PATH-TRAV",
    "AGENT-SQL",
    "MCP-",
    "TAINT-",
    "TOCTOU-",
    "HTTP-BOUND",
    "HTTP-WIRE-",
    "VAULT-UNSEAL-PROM-",
    "SRV-HOST-CONFIG-FULL-",
    "SRV-INFRA-SHELL-",
    "HTTP-ALERT-BRIDGE-",
    "MEET-RECORDINGS-SUBDIR-",
    "DR-COLD-CONFIG-",
    "SSRF-",
    "HTTP-NO-UNBOUNDED-",
    "OAUTH-",
    "WEBHOOK-",
    "SMTP-",
    "MAIL-",
    "EDGE-",
    "WEB-",
    "INGRESS-MULTI-ENTITY-",
    "JWS-",
    "DID-",
    "CVSS-",
    "OSV-",
    "SUBSTRATE-",
    "CANARY-",
    "AI-CLAIM-",
    "CASCADE-",
    "ENTITY-CASCADE-",
    "NO-LEGACY-",
    "DOCKER-",
    "UDEV-",
    "SECRETARY-",
    "CAL-",
    "TWENTY-",
    "KEYRING-",
    "JITSI-",
    "AST-SHARED-",
    "RUST-WORKSPACE-",
    "CARGO-",
    "FOUNDATION-",
    "SOCIAL-IG-SSRF-",
    "SQLITE-",
    "DOVECOT-",
    "IMAP-",
    "HTTP-BEARER-",
    "MEET-",
    "AGENT-",
    "AI-EXTERNAL-",
    "AI-LOCAL-",
    "AI-GSD-",
    "LEGAL-",
    "PLAID-",
    "FS-RENAME-",
    "STEWARD-",
    "GIT-HOOK-",
    "PRECOMMIT-",
    "CI-ENFORCER-",
    "HEALTH-",
    "BND-BETA-",
    "BND-SPLIT-",
    "CLEAN-SEP-",
    "DR-RAID0-",
    "DR-DLQ-",
    "AI-PROMPT-FENCE-",
    "SRV-RPO-",
    "SRV-PITR-",
    "SRV-STONITH-",
    "SRV-HOST-",
    "SRV-LEGACY-",
    "SRV-PG-",
    "SRV-AGENT-",
    "SRV-BUILD-",
    "SRV-DEPLOY-",
    "SRV-DR-",
    "SRV-FIXED-",
    "SRV-GOV-",
    "SRV-K3S-",
    "SRV-LLAMA-",
    "SRV-MAINT-",
    "SRV-ONESHOT-",
    "SRV-POLICY-",
    "SRV-PROMOTER-",
    "SRV-SYSTEMD-",
    "SRV-UPS-",
    "SRV-WAL-",
    "SRV-WEB-",
    "SRV-ENTITY-",
];

fn is_security_rule_b(rule_code: &str) -> bool {
    SECURITY_RULE_PREFIXES_B
        .iter()
        .any(|p| rule_code.starts_with(p))
}

pub fn classify_rule_tier(rule_code: &str) -> RulePriorityTier {
    if rule_code.starts_with("ZERO")
        || rule_code.starts_with("CHAIN")
        || rule_code.starts_with("DP")
        || rule_code.starts_with("FC-GINA")
        || rule_code.starts_with("RES-CUSTODY")
        || rule_code.starts_with("RES-PII")
        || rule_code.starts_with("RES-SHRED")
        || rule_code.starts_with("SEC-HPKE")
        || rule_code.starts_with("SEC-PROMOTER")
        || rule_code.starts_with("SEC-CONTAINER-PHI")
        || rule_code.starts_with("SEC-VAULT-TAIL")
        || rule_code.starts_with("SEC-VAULT-PATH")
        || rule_code.starts_with("SEC-EDGE-CT")
        || rule_code.starts_with("SEC-BOOT-CRYPT")
        || rule_code.starts_with("AUTO-VAULT")
        || rule_code.starts_with("CRYPTO-KDF-BOUND")
        || rule_code.starts_with("CRYPTO-HPKE-AAD")
        || rule_code.starts_with("CRYPTO-SHIGV2")
        || rule_code.starts_with("CRYPTO-MULTICLOUD")
        || rule_code.starts_with("CRYPTO-DEBUG-ASSERT")
        || rule_code.starts_with("CRYPTO-PCS")
        || rule_code.starts_with("VAULT-DEK-EXFIL")
        || rule_code.starts_with("ARCHIVE-SECRET-HYGIENE")
        || rule_code.starts_with("NOMT-SIDECAR-DURABLE-PII")
        || rule_code.starts_with("HPKE-")
        || rule_code.starts_with("OAUTH-STATE-SINGLE-USE")
        || rule_code.starts_with("PII-ENTITY-AAD-V2")
        || rule_code.starts_with("VOTE-SERVICE-SECURITY")
        || rule_code.starts_with("EDGE-PROVENANCE")
        || rule_code.starts_with("X402-")
        || rule_code.starts_with("SENDGRID-ECDSA-")
        || rule_code.starts_with("ENTITY-JURISDICTION-")
        || rule_code.starts_with("SRV-ETC-")
        || rule_code.starts_with("SRV-SECRET-DIR-")
        || rule_code.starts_with("CRYPTO-SUBPROC-")
        || rule_code.starts_with("SUBPROC-SECRET-")
        || rule_code.starts_with("DEK-AND-VAULT-ACL-")
        || rule_code.starts_with("DR-CHAOS-SANDBOX-")
        || rule_code.starts_with("TLS-VERIFY-HOSTNAME-")
        || rule_code.starts_with("VERIFY-STDIN-CHECKED-")
        || rule_code.starts_with("OAUTH-RFC6749-")
        || rule_code.starts_with("OAUTH-FENCED-")
        || rule_code.starts_with("VAULT-CREDENTIAL-SHRED-")
        || rule_code.starts_with("PLAID-UPSTREAM-REMOVE-")
    {
        RulePriorityTier::ZeroCustodyCryptography
    } else if rule_code.starts_with("AUTO-STAT")
        || rule_code.starts_with("AUTO-SUPERIORITY")
        || rule_code.starts_with("AUTO-WARMUP")
        || rule_code.starts_with("AUTO-QUIESCE")
        || rule_code.starts_with("AUTO-DRIFT")
        || rule_code.starts_with("AUTO-WINDOW-PSI")
        || rule_code.starts_with("AUTO-SPEND")
        || rule_code.starts_with("AUTO-CONTEMP")
        || rule_code.starts_with("AUTO-CARRYOVER")
        || rule_code.starts_with("AUTO-ACTUATOR")
        || rule_code.starts_with("AUTO-TSV")
        || rule_code.starts_with("HW-RAT")
        || rule_code.starts_with("HW-PACKAGE-")
        || rule_code.starts_with("TCP-HTTP-SERVER-")
        || rule_code.starts_with("HW-BOOT")
        || rule_code.starts_with("HW-CGROUP-PSI")
        || rule_code.starts_with("PERF")
        || rule_code.starts_with("WASM")
        || rule_code.starts_with("OPP-PERF")
        || rule_code.starts_with("HW-ALIGN")
        || rule_code.starts_with("NET-ALIGN")
        || rule_code.starts_with("SRV-PERF")
        || rule_code.starts_with("KV-")
        || rule_code.starts_with("LLM-")
        || rule_code.starts_with("BURST-")
        || rule_code.starts_with("GPU-")
        || rule_code.starts_with("GOV-")
        || rule_code.starts_with("GOVERNOR-")
        || rule_code.starts_with("SABLIER-")
        || rule_code.starts_with("CGROUP-MEMORY-HIGH-")
        || rule_code.starts_with("ASYNC-DAEMON-")
        || rule_code.starts_with("TOKIO-ASYNC-")
        || rule_code.starts_with("TOKIO-HEALER-")
        || rule_code.starts_with("EBPF-RUST2018-")
        || rule_code.starts_with("TCP-HTTP-SERVER-")
        || rule_code.starts_with("TRAEFIK-SSE-")
        || rule_code.starts_with("EDGE-WORKER-SSE-")
        || rule_code.starts_with("KV-CACHE-")
        || rule_code.starts_with("AI-GATEWAY-EPHEMERAL-")
        || rule_code.starts_with("AI-GATEWAY-PASSIVE-")
        || rule_code.starts_with("AI-GATEWAY-P0-")
        || rule_code.starts_with("KEPLER-GOVERNOR-")
        || rule_code == "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001"
    {
        RulePriorityTier::PerformanceLatency
    } else if is_security_rule_a(rule_code)
        || is_security_rule_b(rule_code)
        || rule_code.starts_with("SSRF-")
        || rule_code.starts_with("WEBHOOK-")
        || rule_code.starts_with("AI-CLAIM-")
        || rule_code.starts_with("SRV-K8S-PROM-")
        || rule_code.starts_with("SRV-HOST-NO-RETIRED-")
        || rule_code.starts_with("SRV-PSI-")
        || rule_code.starts_with("SRV-EBPF-PROBE-")
        || rule_code.starts_with("SRV-SELF-DEPLOY-")
        || rule_code.starts_with("SRV-NO-SHELL-")
        || rule_code.starts_with("SRV-ZERO-SH-")
        || rule_code.starts_with("SYSTEMD-ONESHOT-")
        || rule_code.starts_with("SYSTEMD-ROOT-")
        || rule_code.starts_with("SYSTEMD-TIMER-")
        || rule_code.starts_with("SYSTEMD-NO-EXPLICIT-")
        || rule_code.starts_with("K8S-OCI-IMAGE-VOLUME-")
        || rule_code.starts_with("PROM-CRITICAL-")
        || rule_code.starts_with("PROM-ONESHOT-")
        || rule_code.starts_with("AI-GATEWAY-")
        || rule_code.starts_with("K8S-CANONICAL-")
        || rule_code.starts_with("DOCUMENSO-DRAFT-")
        || rule_code.starts_with("PROMETHEUS-AND-GPU-")
        || rule_code.starts_with("CRM-OUTBOUND-")
        || rule_code.starts_with("GIT-STAGED-MOD-")
        || rule_code.starts_with("CLI-UNKNOWN-")
        || rule_code.starts_with("DR-SANDBOX-")
        || rule_code.starts_with("SECRET-CONFIG-")
        || rule_code.starts_with("EDGE-DO-WEBHOOK-INPUT-")
        || rule_code.starts_with("DOCKER-MEET-")
        || rule_code.starts_with("DOCKER-COMPOSE-")
        || rule_code.starts_with("ZERO-DISALLOWED-TYPES-")
        || rule_code.starts_with("WEB-ROUTES-NO-RAW-")
        || rule_code.starts_with("PLAID-SYNC-SENTINEL-")
        || rule_code.starts_with("MCP-HOSTED-HOSTS-")
        || rule_code.starts_with("CRM-HTTP-SAFETY-")
        || rule_code.starts_with("NO-PROTOCOL-AUTH-FALLBACK-")
        || rule_code.starts_with("UNIFIED-CAPABILITY-AUTH-")
        || rule_code.starts_with("DAO-ZERO-HUMAN-EYES-")
        || rule_code.starts_with("MULTI-TENANT-DELETE-")
        || rule_code.starts_with("ROSTER-MAILBOX-NO-PLACEHOLDER-")
        || rule_code.starts_with("CALENDAR-REMINDER-JWT-HOST-ONLY-")
        || rule_code.starts_with("AI-GATEWAY-SECURITY-POSTURE-")
    {
        RulePriorityTier::SecurityAndPrivacy
    } else if rule_code.starts_with("DDIA")
        || rule_code.starts_with("MIGRATE")
        || rule_code.starts_with("VAULT-OAUTH-DURABILITY-")
        || rule_code.starts_with("NATIVE-BRIDGE-UNIT-PARITY-")
        || rule_code.starts_with("USB-FILESYSTEM-PROVENANCE-")
        || rule_code.starts_with("DATA-INGESTION-NO-SILENT-")
        || rule_code.starts_with("DATAPLANE-SHARED-SCRUB-")
        || rule_code.starts_with("INGEST-MISSINGNESS-UTC-")
        || rule_code.starts_with("DOMAIN-MISSINGNESS-4WAY-")
        || rule_code.starts_with("SYNC-NO-PHANTOM-FRESHNESS-")
        || rule_code.starts_with("BIOSTAT-UTC-OFFSET-")
        || rule_code.starts_with("SRV-DOVECOT24-")
        || rule_code.starts_with("SRV-TWENTY-MULTI-ENTITY-")
        || rule_code.starts_with("CRM-INDEX-PASS-")
        || rule_code.starts_with("LEAD-DRAFT-ENTITY-")
        || rule_code.starts_with("SECRETARY-DIGEST-COMPACT-")
        || rule_code.starts_with("SERVER-TENANT-NEUTRALITY-")
        || rule_code.starts_with("ENTITY-GOVERNANCE-")
        || rule_code.starts_with("SECRETARY-MIME-DECODE-")
        || rule_code.starts_with("SECRETARY-REMINDER-THROTTLE-")
        || rule_code.starts_with("SECRETARY-REMINDER-ASSIGNEE-")
        || rule_code.starts_with("SECRETARY-POST-SEND-COMMIT-")
        || rule_code.starts_with("PROBE-DEGRADATION-SLUG-PARITY-")
        || rule_code.starts_with("WEBHOOK-DIRECT-CRM-STAGE-")
        || rule_code.starts_with("AI-GATEWAY-USAGE-NO-CACHED-")
        || rule_code.starts_with("AI-GATEWAY-VIRTUAL-SLIDING-")
        || rule_code.starts_with("AI-GATEWAY-TOOL-BUDGET-")
        || rule_code.starts_with("TWENTY-CHAT-STALE-STREAM-")
        || rule_code.starts_with("APOLLO-")
        || rule_code.starts_with("LLAMA-BG-")
        || rule_code.starts_with("MAIL-RSPAMD-")
        || rule_code.starts_with("STRIPE-")
        || rule_code.starts_with("CRM-")
        || rule_code.starts_with("SIM-CATALOG-")
        || rule_code.starts_with("TWENTY-")
        || rule_code.starts_with("GPU1-P0-")
        || rule_code.starts_with("SABLIER-CPU-")
        || rule_code.starts_with("COLD-SATELLITE-")
        || rule_code.starts_with("EOD-ROLLUP-")
        || rule_code.starts_with("RESEARCH-")
        || rule_code.starts_with("PROM-CADVISOR-")
        || rule_code.starts_with("TWENTY-GRAPHQL-")
        || rule_code.starts_with("DASHBOARD-")
        || rule_code.starts_with("BACKGROUND-ORCHESTRATOR-")
        || rule_code.starts_with("SOCIAL-")
        || rule_code.starts_with("SUPPORT-")
        || rule_code.starts_with("BILLING-")
        || rule_code.starts_with("LEAD-")
        || rule_code.starts_with("STAT-AB-")
        || rule_code.starts_with("AB-UNIFIED-")
        || rule_code.starts_with("STAT-BANDIT-")
        || rule_code.starts_with("BANDIT-RESERVOIR-")
        || rule_code.starts_with("TTL-")
        || rule_code.starts_with("DOMAIN-CANONICAL-")
        || rule_code.starts_with("TASK-CLAIM-")
        || rule_code.starts_with("GPU-SLOT-")
        || rule_code.starts_with("DB")
        || rule_code.starts_with("DR-PREFIX")
        || rule_code.starts_with("DR-HYDRATE")
        || rule_code.starts_with("DR-DEGRADED")
        || rule_code.starts_with("AUTO-CAND-SHA")
        || rule_code.starts_with("AUTO-SUBPROC-TIMEOUT")
        || rule_code.starts_with("AUTO-AST-CLEAN")
        || rule_code.starts_with("AUTO-EVAL-DIR-PIN")
        || rule_code.starts_with("AUTORESEARCH-EVALUATOR-PIN")
        || rule_code.starts_with("SQL-")
        || rule_code.starts_with("SERDE-WIRE")
        || rule_code.starts_with("AST-NUM")
        || rule_code.starts_with("NUM-")
        || rule_code.starts_with("FLOAT-NAN")
        || rule_code.starts_with("PANIC-")
        || rule_code.starts_with("ASYNC-")
        || rule_code.starts_with("ATOMIC-")
        || rule_code.starts_with("BLOCKING-IO")
        || rule_code.starts_with("DEADLOCK-")
        || rule_code.starts_with("RES-CAUSAL")
        || rule_code.starts_with("POT-FLOAT-LOOP")
        || rule_code.starts_with("TEST-VACUITY")
        || rule_code.starts_with("STAT-FDR-NAN")
        || rule_code.starts_with("STAT-HYP-GUARD")
        || rule_code.starts_with("STAT-SKIP-ATTRITION")
        || rule_code.starts_with("STAT-CR1-RANK")
        || rule_code.starts_with("RES-PGX-PGS")
        || rule_code.starts_with("RES-POLICY-GATE")
        || rule_code.starts_with("DB-SQLITE-MIGRATE")
        || rule_code.starts_with("CI-YAML-DUPKEY")
        || rule_code.starts_with("BIO-VCF-NORM")
        || rule_code.starts_with("PG-ARCHIVE-")
        || rule_code.starts_with("STAT-")
        || rule_code.starts_with("ENTRA-")
        || rule_code.starts_with("FEE-")
        || rule_code.starts_with("USPTO-")
        || rule_code.starts_with("AUTORESEARCH-CONTENT-")
        || rule_code.starts_with("MEDIA-PROMPT-LOCK-")
        || rule_code.starts_with("SLA-")
    {
        RulePriorityTier::DataIntegrityAndDDIA
    } else if rule_code.starts_with("BEHAV")
        || rule_code.starts_with("UX")
        || rule_code.starts_with("A11Y")
        || rule_code.starts_with("JOURNEY")
    {
        RulePriorityTier::UserPsychologyAndUX
    } else if rule_code.starts_with("DDD")
        || rule_code.starts_with("CLIPPY-")
        || rule_code.starts_with("POT")
        || rule_code.starts_with("ARCH")
        || rule_code.starts_with("AST-CCN")
        || rule_code.starts_with("METRIC-")
        || rule_code.starts_with("SRV-INFRA")
        || rule_code.starts_with("SRV-APP")
        || rule_code.starts_with("SRV-CRON")
        || rule_code.starts_with("RES-HERMETIC")
        || rule_code.starts_with("RES-MANIFEST")
        || rule_code.starts_with("RES-CARGO")
        || rule_code.starts_with("RES-SEQUESTER")
        || rule_code.starts_with("FC-PORTABLE")
        || rule_code.starts_with("FC-MEDIA")
        || rule_code.starts_with("PROTO-")
        || rule_code.starts_with("FORMAL")
        || rule_code.starts_with("LANG-RUST")
        || rule_code.starts_with("RUST-FIRST")
        || rule_code.starts_with("ROOT-")
        || rule_code.starts_with("HYGIENE-")
        || rule_code.starts_with("DISC-")
        || rule_code.starts_with("PKG-")
        || rule_code.starts_with("REPO-")
        || rule_code.starts_with("WS-")
        || rule_code.starts_with("BND-PALLET")
        || rule_code.starts_with("BND-SUBWS-LOCK")
        || rule_code.starts_with("BND-MIGRATE")
        || rule_code.starts_with("BND-CLEAN-TREE")
        || rule_code.starts_with("BND-ALLOWLIST-BIJ")
        || rule_code.starts_with("BND-LINTER-SELF")
    {
        RulePriorityTier::ArchitecturalPurity
    } else {
        RulePriorityTier::ErgonomicConvenience
    }
}

pub fn reconcile_rule_contradictions(findings: &[Finding]) -> ReconciliationReport {
    let mut report = ReconciliationReport {
        total_findings_analyzed: findings.len(),
        ..Default::default()
    };

    let site_map = {
        let mut map: HashMap<String, Vec<&Finding>> = HashMap::new();
        for f in findings {
            map.entry(f.file.display().to_string()).or_default().push(f);
        }
        map
    };

    for (site, group) in site_map {
        if group.len() < 2 {
            continue;
        }
        for i in 0..group.len() {
            for j in (i + 1)..group.len() {
                let f_a = group[i];
                let f_b = group[j];
                let tier_a = classify_rule_tier(&f_a.rule_code);
                let tier_b = classify_rule_tier(&f_b.rule_code);

                if tier_a != tier_b || (f_a.line == f_b.line && f_a.rule_code != f_b.rule_code) {
                    let (winner, winning_tier, loser) = if tier_a > tier_b {
                        (&f_a.rule_code, tier_a, &f_b.rule_code)
                    } else {
                        (&f_b.rule_code, tier_b, &f_a.rule_code)
                    };

                    let (res, recipe) = resolve_tension(winner, loser);
                    report.conflicts_detected += 1;
                    report.conflicts_reconciled += 1;
                    report.resolutions.push(ReconciledConflict {
                        surface_location: site.clone(),
                        rule_a: f_a.rule_code.clone(),
                        rule_b: f_b.rule_code.clone(),
                        winning_rule: winner.clone(),
                        winning_tier,
                        common_sense_resolution: res,
                        prescribed_recipe: recipe,
                    });
                }
            }
        }
    }

    report
}

fn resolve_tension(winner: &str, loser: &str) -> (String, String) {
    if (winner.contains("SEC") || winner.contains("HTMX-002")) && loser.contains("BEHAV-005") {
        (
            "Security takes precedence over sub-400ms speed.".to_string(),
            "Prescribe non-blocking confirmation dialog with optimistic hx-indicator.".to_string(),
        )
    } else if winner.contains("DDIA") && loser.contains("DDD") {
        (
            "Data Integrity takes precedence over DDD abstraction purity.".to_string(),
            "Grant scoped adapter borrow with zero-copy projection.".to_string(),
        )
    } else {
        (
            format!("Rule [{winner}] governs over [{loser}]."),
            "Apply higher-tier constraint with scoped exemption for secondary rule.".to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_security_overrules_ergonomics_tension() {
        let f1 = Finding::new(
            "HTMX-002",
            crate::findings::Severity::High,
            "CSRF missing",
            PathBuf::from("transfer.html"),
            10,
        );
        let f2 = Finding::new(
            "BEHAV-005",
            crate::findings::Severity::Medium,
            "Missing indicator",
            PathBuf::from("transfer.html"),
            10,
        );

        let report = reconcile_rule_contradictions(&[f1, f2]);
        assert_eq!(report.conflicts_detected, 1);
        assert_eq!(report.resolutions[0].winning_rule, "HTMX-002");
    }

    #[test]
    fn test_precedence_tier_ordering() {
        assert!(RulePriorityTier::ZeroCustodyCryptography > RulePriorityTier::SecurityAndPrivacy);
        assert!(RulePriorityTier::SecurityAndPrivacy > RulePriorityTier::DataIntegrityAndDDIA);
        assert!(RulePriorityTier::DataIntegrityAndDDIA > RulePriorityTier::UserPsychologyAndUX);
        assert!(RulePriorityTier::UserPsychologyAndUX > RulePriorityTier::PerformanceLatency);
        assert!(RulePriorityTier::PerformanceLatency > RulePriorityTier::ArchitecturalPurity);
        for rule in [
            "FC-GINA-001",
            "RES-CUSTODY-001",
            "RES-PII-001",
            "SEC-HPKE-001",
            "BND-ENT-001",
            "AUTO-SANDBOX-001",
            "AUTO-HONEST-001",
            "AUTO-EVAL-PIN-001",
            "AIS-SYNC-001",
            "AIS-BIN-ATTEST-001",
            "K8S-PSS-001",
            "K8S-NETPOL-001",
            "K8S-VAP-POD-001",
            "RAW-HTTP-001",
            "RUST-UNSAFE-URING-001",
            "CRYPTO-KDF-BOUND-001",
            "FS-ATOMIC-001",
            "SRV-AUTH-ENV-001",
            "SRV-EBPF-EXEC-001",
            "SRV-SWAP-BOOT-001",
            "SRV-CRON-002",
            "HW-CGROUP-007",
            "K8S-VAP-AUTH-002",
            "SRV-CONSENSUS-005",
            "HW-SLA-WEIBULL-001",
            "EDGE-PROVENANCE-STRICT-002",
            "SRV-PG-AMCHECK-001",
            "SYSTEMD-DYNAMIC-USER-001",
            "SRV-PAM-NO-SUDO-001",
            "REPO-SEP-001",
            "AUTO-STAT-001",
            "AUTO-STAT-002",
            "AUTO-QUIESCE-001",
            "AUTO-DRIFT-001",
            "AUTO-WINDOW-PSI-001",
            "AUTO-SPEND-001",
            "AUTO-CONTEMP-001",
            "AUTO-SUPERIORITY-001",
            "AUTO-WARMUP-001",
            "DOCKER-SEC-001",
            "DOCKER-SEC-002",
            "DOCKER-DIGEST-001",
            "SYSTEMD-SWAP-001",
            "SEC-MEM-001",
            "SEC-ARGV-001",
            "PROM-ATOMIC-001",
            "SRV-CONSENSUS-002",
            "SRV-CONSENSUS-003",
            "SRV-CONSENSUS-004",
            "SRV-SQLITE-LOCK-001",
            "DR-HYDRATE-001",
            "DR-HYDRATE-002",
            "DR-SANDBOX-001",
            "HW-RAT-001",
            "HW-BOOT-001",
            "CRYPTO-SHIGV2-001",
            "SRV-EBPF-EXEC-002",
            "SRV-EBPF-DROP-001",
            "K8S-VAP-POD-002",
            "FS-ATOMIC-002",
            "FS-ATOMIC-003",
            "FS-ATOMIC-004",
            "REPO-SEP-002",
            "REPO-SEP-003",
            "REPO-SEP-004",
            "REPO-SEP-005",
            "REPO-SEP-006",
            "FORMAL-VACUITY-001",
            "FORMAL-AXIOM-001",
            "SRV-CNI-001",
            "SRV-CONSENSUS-001",
            "SRV-DO-GATE-001",
            "SRV-CGROUP-001",
            "SRV-SQL-CLI-001",
            "DR-PREFIX-001",
            "SRV-APP-001",
            "RES-HERMETIC-001",
            "RES-MANIFEST-001",
            "RES-CARGO-001",
            "RES-SHRED-001",
            "RES-PII-002",
            "SEC-PROMOTER-001",
            "BND-REPO-001",
            "RAW-HTTP-001",
            "RUST-UNSAFE-URING-001",
            "AUTO-VAULT-001",
            "AUTO-COLDSTART-001",
            "PATH-TRAV-001",
            "AGENT-SQL-001",
            "MCP-VERIFY-001",
            "MCP-X402-ORDER-001",
            "SERDE-WIRE-001",
            "ASYNC-MUTEX-001",
            "ASYNC-CANCEL-001",
            "ATOMIC-ORDER-001",
            "BLOCKING-IO-001",
            "HTTP-BOUND-001",
            "AST-NUM-DIV-001",
            "FLOAT-NAN-001",
            "DISC-HORIZ-001",
            "FC-PORTABLE-001",
            "PROTO-ISO-001",
            "SEC-EXEC-DESER-001",
            "RES-CAUSAL-DSP-001",
            "SEC-CONTAINER-PHI-001",
            "SEC-VAULT-TAIL-001",
            "POT-FLOAT-LOOP-001",
            "TEST-VACUITY-001",
            "PKG-HERMETIC-001",
            "BND-REPO-002",
            "BND-PALLET-001",
            "FC-GINA-002",
            "AUTO-SANDBOX-002",
            "CRYPTO-HPKE-AAD-001",
            "RES-CAUSAL-DSP-002",
            "SEC-EXEC-DESER-002",
            "SEC-PY-TMP-001",
            "DB-PY-DROP-001",
            "STAT-FDR-NAN-001",
            "BND-SUBWS-LOCK-001",
            "BND-MIGRATE-001",
            "BND-ALLOWLIST-BIJ-001",
            "AUTO-SANDBOX-003",
            "DB-SQLITE-MIGRATE-002",
            "STAT-HYP-GUARD-002",
            "CRYPTO-HPKE-SUITE-002",
            "FORMAL-LEAN-002",
            "CRYPTO-AUDIT-CHAIN-001",
            "RES-SHRED-002",
            "STAT-SKIP-ATTRITION-001",
            "POT-INDEX-LOOP-002",
            "BND-LINTER-SELF-001",
            "RES-PGX-PGS-001",
            "RES-POLICY-GATE-001",
            "SEC-MANIFEST-BIJ-001",
            "CRYPTO-HPKE-DIGEST-002",
            "SEC-PY-TMP-002",
            "AUTO-SANDBOX-004",
            "POT-SHRED-LOOP-001",
            "CI-YAML-DUPKEY-001",
            "BND-CLEAN-TREE-001",
            "SEC-VAULT-PATH-001",
            "SEC-YAML-SPEC-001",
            "SEC-EDGE-CT-001",
            "BIO-VCF-NORM-001",
            "BND-PORTABLE-MCP-001",
            "SEC-BOOT-CRYPT-001",
            "SEC-HTTP-RANGE-001",
            "STAT-CR1-RANK-001",
            "AST-CCN-001",
            "METRIC-CCN-001",
            "BND-ENT-009",
            "DR-DEGRADED-MIRROR-001",
            "EDGE-PROVENANCE-001",
            "AUTO-CAND-SHA-001",
            "AUTO-SUBPROC-TIMEOUT-001",
            "BND-AIS-BLEED-001",
            "HOST-ISO-002",
            "COMMERCIAL-CARGO-DAG-001",
            "FOUNDATION-SYNC-PARITY-001",
            "CRYPTO-DEBUG-ASSERT-001",
            "COOKIE-RFC6265-GRAMMAR-001",
            "TEST-VACUITY-002",
            "K8S-NS-TOMBSTONE-001",
            "K8S-NETPOL-ENTITY-002",
            "AIS-TOPO-CAP-001",
            "CRYPTO-PCS-001",
            "VAULT-DEK-EXFIL-001",
            "HOST-ISO-003",
            "HEX-PORTS-PURITY-001",
            "FOUNDATION-DAG-001",
            "AUTO-AST-CLEAN-001",
            "AUTO-EVAL-DIR-PIN-001",
            "AIS-CORE-ZERO-COMMERCIAL-001",
            "SEC-UNIVERSAL-SCRIPT-SAFE-001",
            "FOUNDATION-SYNC-GUARD-002",
            "SIM-GINA-PURGE-001",
            "SRV-CRI-CGROUP-002",
            "HPKE-RFC9180-STRICT-001",
            "SERVICE-AUTH-REPLAY-001",
            "AUTORESEARCH-EVALUATOR-PIN-001",
            "AIS-CORE-TOTAL-AGNOSTIC-002",
            "VOTE-SERVICE-SECURITY-001",
            "OAUTH-STATE-SINGLE-USE-001",
            "PII-ENTITY-AAD-V2-001",
            "TEST-ENV-MUTATION-SAFE-001",
            "RECOURSE-ROUNDING-SUFFICIENCY-001",
            "DP-BUDGET-CANONICAL-REFUND-001",
            "AUTORESEARCH-GRADIENT-HEALTH-002",
            "AIS-EMPIRICAL-PROVENANCE-001",
            "SRV-SELF-DEPLOY-RESTART-001",
            "SRV-KUBELET-RESERVE-001",
            "SRV-PV-DOCKER-COUPLE-001",
            "AUTO-CAPACITY-BUDGET-001",
            "SDK-HTTP-BOUND-001",
            "OAUTH-HTTP-BOUND-001",
            "HTTP-JSON-BOUND-001",
            "STRIPE-CONNECT-WEBHOOK-ACCT-002",
            "HPKE-CONTEXT-PIN-002",
            "RAW-HTTP-431-BOUND-002",
            "DP-DURABLE-NANO-PARITY-002",
            "AB-ACTIVE-HOLM-FWER-001",
            "AIS-ZERO-SELF-BLEED-003",
            "OUTBOX-FAILED-RECLAIM-001",
            "PAYMENT-INTENT-TERMINAL-001",
            "DP-SPLIT-CONSERVATION-001",
            "SIM-VENDOR-CSP-001",
            "AIS-ROUND-PARITY-001",
            "SH-HEREDOC-BARE-CONF-001",
            "SRV-DEPLOY-CGROUP-CRI-001",
            "SRV-GOV-BOUNDED-001",
            "PROTO-IMAP-BOUNDED-HONEST-001",
            "STAT-BANDIT-FINITE-001",
            "BND-PROD-BETA-NETPOL-001",
            "MIGRATION-ZERO-DEAD-RESIDUE-001",
            "SRV-GOV-WIRE-HEADER-002",
            "OUTBOX-DOCUMENSO-BYPASS-DAG-001",
            "TRAEFIK-MEDIA-HASH-REGEX-001",
            "BANDIT-SNIPS-CONSERVATION-002",
            "STAT-NESTED-INNER-SCALE-001",
            "LANG-RUST-SHELL-ALLOWLIST-002",
            "AIS-WALKDIR-SUBTREE-PRUNE-001",
            "AGENT-BOOT-JITTER-AND-CADENCE-001",
            "AGENT-GITHUB-REMOTE-GROUNDED-001",
            "SABLIER-SLIDING-SESSION-AND-EMPTY-UA-001",
            "MAIL-BULK-SPAM-DEMOTE-AND-DEFANG-001",
            "CRM-METADATA-SELF-HEAL-001",
            "CAL-SIGNED-WEBHOOK-AND-CANCEL-REVOKE-001",
            "FOUNDATION-GIT-REV-FRESHNESS-003",
            "SRV-WEBSITE-DEPLOY-CGROUP-001",
            "TWENTY-METADATA-GQL-STRICT-001",
            "MAIL-RSPAMD-RFC3834-DEMOTE-002",
            "CAL-JITSI-JWT-AND-MEET-META-001",
            "TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE-001",
            "EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER-001",
            "TELEMETRY-SIGNAL-NOISE-CALIBRATION-001",
            "BRAND-CROSS-BLEED-001",
            "PROTO-VENDOR-AGNOSTIC-001",
            "HTTP-AUTH-RFC9110-BEARER-001",
            "AI-PROMPT-REDACT-AND-IMDS-003",
            "WEB-SSR-BOUNDED-FETCH-002",
            "CRYPTO-MERKLE-RFC9162-002",
            "PROTO-MASTER-LAW-DOMAIN-AND-HLC-001",
            "STAT-DELONG-AND-MURPHY-002",
            "FOUNDATION-ISOLATION-TOTALITY-003",
            "SESSION-EXPIRY-AND-FK-CASCADE-002",
            "MIGRATION-UNCOMPILED-ORPHAN-RS-002",
            "RATE-LIMIT-EXT-IPV6-AND-METHOD-002",
            "NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT-002",
            "WEB-STANDALONE-FORM-RELAY-002",
            "AIS-MUTATION-QUOTE-AWARE-001",
            "PROTO-MASTER-LAW-TOTAL-PARITY-002",
            "SIM-GENOME-LOCUS-BIJECTION-001",
            "SIM-DOCAS-GERSHGORIN-AND-EXPECTATION-001",
            "CUSTODY-FIREWALL-ENUM-PARITY-001",
            "FC-GINA-CELLGEMMA-AND-PERTURB-003",
            "SRV-VRAM-BUDGET-AND-KEPLER-FIT-001",
            "BIO-PERTURB-RESIDUAL-AND-ASSAY-GUARD-001",
            "STAT-MULTI-GENE-FDR-001",
            "BIO-PDE-BOUNDARY-HONESTY-001",
            "AI-SSRF-USERINFO-001",
            "MCP-2025-SPEC-AUTH-001",
            "ENTITY-CELL-SPLITBRAIN-001",
            "MAIL-TLS-IP-SNI-001",
            "BANDIT-PHIPSON-SMYTH-001",
            "AUTO-KEPLER-FULLSRC-001",
            "CARGO-CONFIG-PROFILE-SHADOW-001",
            "RUST-WORKSPACE-LINTS-PARITY-001",
            "CARGO-DENY-HAKARI-INTEGRITY-001",
            "DP-ALIAS-CONSOLIDATION-ATOMIC-001",
            "SQL-FIN-NO-FLOAT-CAST-001",
            "WEB-SOVEREIGN-URL-ALLOWLIST-004",
            "FOUNDATION-LOCKFILE-HEAD-PARITY-004",
            "DB-PRAGMA-FK-RESTORE-001",
            "SCHEMA-QUERY-COLUMN-BIJECTION-001",
            "IMAP-LITERAL-FRAMING-001",
            "BANDIT-INTERVENTIONAL-PROPENSITY-001",
            "SQLITE-CELL-COMPLETE-LIFECYCLE-001",
            "SOCIAL-NO-HARDCODED-TIMESTAMP-001",
            "FOUNDATION-AIS-PARITY-005",
            "MCP-ORIGIN-URL-PARSE-AND-JSONRPC-001",
            "JITSI-JWT-SUB-XMPP-DOMAIN-001",
            "CAL-WEBHOOK-STRICT-TRIGGER-001",
            "SECRETARY-ARCHIVE-0600-ATOMIC-001",
            "AIS-SCAN-JSON-COMPLETE-FINDINGS-001",
            "KEYRING-STRICT-ENTITY-ISOLATION-001",
            "MCP-TRANSPORT-PARITY-002",
            "SSRF-CGNAT-AND-RPC-ALLOWLIST-001",
            "STAT-MARTINGALE-SIMPLEX-CONSERVATION-001",
            "SQLITE-SINGLE-HANDLE-AND-TASK-KIND-001",
            "SBOM-CARGO-LOCK-PARITY-001",
            "TWENTY-SCHEMA-PAYLOAD-BIJECTION-001",
            "SECRETARY-CRM-SOLE-MEDIATOR-001",
            "TWENTY-WEBHOOK-ECHO-GUARD-001",
            "CRM-REPORT-IDEMPOTENT-DEDUP-001",
            "SSRF-CROSS-REPO-IPV6-COMPAT-AND-FQDN-003",
            "HTTP-NO-UNBOUNDED-CLIENT-NEW-001",
            "OAUTH-SESSION-CACHE-REUSE-001",
            "OAUTH-ROTATION-INVALIDATE-CACHE-001",
            "WEBHOOK-NO-QUERY-SECRET-TOKEN-001",
            "SMTP-BOUNDED-LINE-AND-RFC5322-HDRS-001",
            "STRIPE-SUB-QTY-INTERVAL-AND-PARTIAL-REFUND-001",
            "CRM-EMAIL-DEDUPE-PERCENT-ENCODE-001",
            "EDGE-BUFFER-BOUNDED-STREAM-AND-QUERY-STRIP-001",
            "WEB-CSP-NO-PROD-UNSAFE-EVAL-AND-DEAD-N8N-001",
            "WEB-CORS-DOMAIN-ISOLATION-AND-VARY-001",
            "DOCKER-MONOREPO-CONTEXT-PARITY-001",
            "WEB-VITEST-SCRIPT-AND-ENV-PARITY-001",
            "AI-CLAIM-MARKDOWN-AND-501C3-URL-TOCTOU-001",
            "CASCADE-CAMPAIGN-CRM-IDEMPOTENT-001",
            "AIS-RECONCILER-TIER-TOTALITY-001",
            "OAUTH-REVOCATION-INVALIDATE-AND-REFRESH-002",
            "SOCIAL-IG-SSRF-AND-X-TCO-LEN-001",
            "WEB-HEALTH-NO-HEAP-OR-ENV-LEAK-001",
            "WEB-ESLINT-NO-EXPLICIT-ANY-AND-VALID-SCRIPTS-001",
            "AIS-DEDUP-OUTER-LEX-STATE-001",
            "STAT-BANDIT-SIMPLEX-INVERSE-CDF-001",
            "DDIA-TASK-ACK-AFTER-EFFECT-001",
            "SQLITE-HYDRATE-PREUNLINK-WAL-AND-FAILCLOSED-SHA-001",
            "WEB-RATE-LIMIT-RETRY-AFTER-AND-JSON-400-001",
            "ARCH-ZAPLIT-WORKSPACE-PARITY-AND-MUTATION-LEX-001",
            "SECRETARY-REPORT-READ-MUST-STAGE-CRM-001",
            "STAT-BANDIT-STAGGERED-OVERLAP-AND-SIMPLEX-STORE-001",
            "DOCKER-CONTEXT-IGNORE-AND-AGENT-ROLLOUT-STATUS-001",
            "WEB-MIDDLEWARE-REQID-SANITIZE-AND-FORWARD-001",
            "SQL-DLQ-IDENTIFIER-ALLOWLIST-AND-PARAM-INTERVAL-001",
            "AIS-RECONCILER-SOURCE-TOTALITY-002",
            "STAT-BY-FDR-ADAPTIVE-PERM-AND-STRICT-FMT-001",
            "DDIA-OUTBOX-PUBLISHING-ATTEMPTS-AND-CRM-RECONCILE-001",
            "WEB-SHARED-FORM-SCHEMA-SSOT-AND-CI-GATE-001",
            "AIS-COVERAGE-BLEED-SELECT-AND-CATALOG-HYGIENE-001",
            "AIS-JS-TS-LEX-COMMENT-STRIP-PARITY-001",
            "CLIPPY-SINGLETON-ROOT-CFG-001",
            "WEBHOOK-OUTBOUND-SSRF-PIN-001",
            "DB-EXECUTOR-POOL-ACQUIRE-001",
            "AB-UNIFIED-CANONICAL-ENGINE-001",
            "WEB-NO-DEAD-N8N-FORM-CLIENT-001",
            "CRM-LOGIC-FN-SSRF-AND-TOKEN-SCOPE-001",
            "DP-DURABLE-SYNC-BYPASS-AND-POISON-001",
            "DB-POOL-SHARED-AND-AUTOCOMMIT-GUARD-001",
            "DP-SCORE-LEDGER-SYNC-FAIL-CLOSED-001",
            "CRYPTO-NO-BESPOKE-BASE64-WORKSPACE-001",
            "CRM-UNIFIED-FETCH-AND-JITSI-AUTH-001",
            "PG-ARCHIVE-CMD-ATOMIC-FSYNC-NO-CP-N-001",
            "K8S-DOCKER-CRI-IMAGE-VOLUME-EMPTYDIR-001",
            "VAULT-LOGROTATE-SIGHUP-NONROOT-DAC-001",
            "SRV-PROMOTER-DUMP-AND-PG-HEALTH-001",
            "VAULT-NETNS-PROC-MOUNTINFO-ATTEST-001",
            "HTTP-NETNS-MONOTONIC-DEADLINE-001",
            "SRV-UPS-LOWBATT-ALL-PG-CHECKPOINT-001",
            "SRV-VERIFY-ENTITY-WAL-AND-ROTATE-TIMER-001",
            "MCP-HOGQL-TABLE-FN-AND-LEX-001",
            "STRIPE-CURRENCY-STATUS-PAGINATION-001",
            "EDGE-MULTI-ENTITY-WEBHOOK-PARITY-001",
            "AIS-COVERAGE-BLEED-SYMBOL-SAMPLES-001",
            "VAULT-NETNS-FD-ATTEST-NO-PID-TOCTOU-001",
            "DR-VAULT-RAFT-SNAPSHOT-FAIL-CLOSED-001",
            "SRV-VERIFY-ALL-ENTITY-PG-NO-SAT-FALLBACK-001",
            "DR-RPO-ENTITY-LSN-AND-FAIL-CLOSED-001",
            "PROM-ALERT-EMITTED-METRIC-BIJECTION-001",
            "INGRESS-MULTI-ENTITY-AGENT-BIJECTION-001",
            "EDGE-REPLAY-PATH-BINDING-AND-WEBHOOK-SEP-001",
            "STAT-MIXED-FILTRATION-NO-DATA-DROP-001",
            "DR-DLQ-LEASE-RECOVERY-AND-CB-ATOMIC-001",
            "AIS-CATALOG-CANONICAL-DISCOVERY-001",
            "SYSTEMD-AI-NO-DOCKER-OR-LXD-SOCK-001",
            "RUST-SPSC-SYNC-EXCLUSIVITY-001",
            "SRV-HEARTBEAT-EPOCH-HEADER-PROP-001",
            "HTTP-PROMOTER-WRITE-DEADLINE-001",
            "SRV-UFW-SD-SERVER-GATE-001",
            "FL-STORE-WAL-AND-DP-DECODER-001",
            "DP-STATELESS-SCORE-HOSTED-GUARD-001",
            "CRM-POLYGLOT-HTTP-JITSI-AND-GRAPHQL-001",
            "WEB-BOUNDED-FORM-AND-FAILCLOSED-SINK-001",
            "CRM-ACTIVITY-QUEUE-NON-STARVATION-001",
            "MEET-ENTITY-ISOLATION-AND-ROOM-GUARD-001",
            "MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN-001",
            "CLOUDRUN-PNPM11-AND-ENV-PRESERVE-001",
            "AIS-SQL-BIJECTION-POLYGLOT-TS-JS-001",
            "SRV-K8S-PROM-LIFECYCLE-RELOAD-AND-RULE-VERIFY-001",
            "SYSTEMD-ONESHOT-STARTLIMIT-WINDOW-001",
            "SRV-HOST-NO-RETIRED-OLLAMA-OR-SH-BIN-001",
            "SRV-ETC-SECRET-DIR-DAC-ENUM-001",
            "SRV-PSI-FD-AND-FENCE-FLOCK-FAILCLOSED-001",
            "PROM-CRITICAL-DR-AND-KMS-ALERT-COVERAGE-001",
            "SIM-CATALOG-NO-STUBS-AND-GINA-SCOPE-001",
            "TWENTY-ENUM-AND-RECORD-EDITOR-BIJECTION-001",
            "TWENTY-SIDEBAR-AND-DASHBOARD-HOOK-PARITY-001",
            "CRM-REPORT-DAILY-UPSERT-NO-SPAM-001",
            "COLD-SATELLITE-HYGIENE-PARITY-001",
            "CGROUP-MEMORY-HIGH-PAGE-ALIGNED-001",
            "SRV-EBPF-PROBE-MANIFEST-ATTEST-001",
            "ASYNC-DAEMON-NO-SYNC-RUNTIME-PER-TICK-001",
            "CRYPTO-SUBPROC-STDIN-WRITE-CHECKED-001",
            "SYSTEMD-ROOT-DAEMON-NO-AMBIENT-AND-NNP-001",
            "DOCKER-MEET-NO-NEW-PRIVILEGES-TOTALITY-001",
            "API-ROUTES-SHARED-DB-POOL-ONLY-001",
            "FL-STORE-PRAGMA-STRICT-AND-WAL-GUARD-001",
            "CRM-GRAPHQL-AST-ALLOWLIST-AND-DEPTH-001",
            "WEB-API-STREAM-BOUND-AND-UPSTREAM-REDIRECT-001",
            "BUILD-POLYGLOT-TSC-AND-REQWEST-GATE-001",
            "DOCKER-COMPOSE-EXPLICIT-PROJECT-NAME-001",
            "SRV-SECRET-DIR-DEFAULT-DENY-DAC-001",
            "SRV-SELF-DEPLOY-COMPOSE-PARITY-SYNC-001",
            "SUBPROC-SECRET-STDIN-CHECKED-TOTALITY-001",
            "TOKIO-ASYNC-NO-BLOCKING-SUBPROC-OR-SYNC-RT-001",
            "EBPF-RUST2018-IDIOMS-AND-PANIC-LIFETIME-001",
            "TWENTY-WEBHOOK-METADATA-FLAT-QUERY-001",
            "CRM-REPORT-AND-TASK-PROBE-BIJECTION-001",
            "MAIL-PHISHING-SIEVE-NO-P1-AMPLIFY-001",
            "EOD-ROLLUP-PER-ENTITY-WATERMARK-001",
            "KEYRING-SLOT-CALLER-BIJECTION-001",
            "RESEARCH-SIGNAL-AND-WEB-VITALS-SINK-PARITY-001",
            "COLD-SATELLITE-SINGLE-SWEEP-001",
            "SUPPORT-NO-ORPHAN-EOD-NOTES-001",
            "MAIL-RFC5322-FAKE-REPLY-AND-SEC-TRASH-001",
            "BILLING-NO-DUPLICATE-DOCUMENSO-WAKE-001",
            "TWENTY-WEBHOOK-NO-WILDCARD-ECHO-001",
            "CVSS-V4-OFFICIAL-MACROVECTOR-AND-SBOM-BIJECTION-001",
            "SOCIAL-GOV-COMMIT-AND-STALE-RESERVE-001",
            "SRV-NO-SHELL-INTERP-PRIVILEGED-OPS-001",
            "DEK-AND-VAULT-ACL-STDIN-CHECKED-001",
            "DR-CHAOS-SANDBOX-RAM-MOUNT-AND-RAII-001",
            "K8S-OCI-IMAGE-VOLUME-MOUNT-TOTALITY-001",
            "SYSTEMD-TIMER-AND-PERIPHERAL-SANDBOX-001",
            "TOKIO-HEALER-AND-SHEDDER-SPAWN-BLOCKING-001",
            "SYSTEMD-NO-EXPLICIT-USER-ROOT-WITH-SECCOMP-001",
            "PROM-ONESHOT-FAILED-NYQUIST-WINDOW-001",
            "TLS-VERIFY-HOSTNAME-AND-NO-SHELL-PIPE-001",
            "VERIFY-STDIN-CHECKED-FAIL-CLOSED-001",
            "SRV-ZERO-SH-OUT-WRAPPER-001",
            "AI-GATEWAY-PER-ENTITY-CONSTANT-TIME-AUTH-001",
            "DOCUMENSO-DRAFT-ONLY-NO-DISTRIBUTE-001",
            "GPU1-P0-RESERVATION-AND-NO-STALE-KEEPALIVE-001",
            "TWENTY-REST-STARTING-AFTER-AND-BANDIT-IDEMPOTENCY-001",
            "PROMETHEUS-AND-GPU-LEDGER-ENTITY-FILTER-001",
            "SABLIER-CPU-WAKE-DECOUPLED-AND-TIMEOUT-001",
            "K8S-CANONICAL-ENTITY-LABEL-001",
            "APOLLO-CORPORATE-NAME-AND-CHANNEL-TAG-001",
            "TWENTY-SCHEMA-VERIFY-UNIT-PARITY-001",
            "LLAMA-BG-SLOT0-AND-TAIL-CAPSULE-001",
            "AI-GATEWAY-DEDICATED-BODY-LIMIT-001",
            "MAIL-RSPAMD-FAKE-REPLY-AND-COLON-WS-001",
            "CLI-UNKNOWN-SUBCOMMAND-AND-TRY-JOIN-FLATTEN-001",
            "DR-SANDBOX-PG-TCP-READY-AND-PIPE-STDERR-001",
            "SECRET-CONFIG-ZEROIZING-MEMORY-001",
            "EDGE-DO-WEBHOOK-INPUT-ATOB-AND-DLQ-PRUNE-001",
            "BURST-ROUTER-MODEL-NAME-REQUIRED-001",
            "GOVERNOR-P0-BURST-SAVEPOINT-EXEMPT-001",
            "RESEARCH-CASCADE-TRI-ENTITY-GINA-PARITY-001",
            "GOVERNOR-SABLIER-NO-HEAVY-LANE-SATURATION-001",
            "TRAEFIK-SSE-NO-OXY-RESPONSE-BUFFER-001",
            "EDGE-WORKER-SSE-STREAM-DEADLINE-001",
            "AI-GATEWAY-LIVE-SSE-TOKEN-STREAM-001",
            "ZERO-DISALLOWED-TYPES-AND-LEGACY-DB-POOL-001",
            "WEB-ROUTES-NO-RAW-SHARED-DB-BYPASS-001",
            "PLAID-SYNC-SENTINEL-AND-NO-BROWSER-SYNC-001",
            "MCP-HOSTED-HOSTS-CORS-AND-URL-HOST-SSRF-001",
            "CRM-HTTP-SAFETY-BOUNDARY-AND-STREAM-CAP-001",
            "KV-CACHE-STATIC-SYSTEM-AND-CHUNK-COMPACT-001",
            "BURST-P0-PREEMPTS-BACKGROUND-KV-SLOT-001",
            "PROM-CADVISOR-POD-EMPTY-CONTAINER-LABEL-001",
            "RESEARCH-CASCADE-SINGLEFLIGHT-LOCK-001",
            "TWENTY-GRAPHQL-LAYOUT-SCHEMA-PARITY-001",
            "AI-GATEWAY-EPHEMERAL-BROWSING-CONTEXT-TAIL-001",
            "DASHBOARD-AGGREGATE-OP-AND-TRI-ENTITY-SIM-SYNC-001",
            "AI-GATEWAY-PASSIVE-VIEW-CTX-NO-IMPERATIVE-001",
            "AI-GATEWAY-P0-FAST-LANE-FALLBACK-001",
            "KEPLER-GOVERNOR-TJMAX-HYSTERESIS-PARITY-001",
            "BACKGROUND-ORCHESTRATOR-DETERMINISTIC-BOUNDARY-001",
        ] {
            assert_ne!(
                classify_rule_tier(rule),
                RulePriorityTier::ErgonomicConvenience,
                "Rule {rule} must not fall back to ErgonomicConvenience"
            );
        }
        // Source-tree totality gate: zero production rule literals in ais-core/src may fall through
        // to ErgonomicConvenience.
        let rule_re = regex::Regex::new(r#""([A-Z][A-Z0-9]+(?:-[A-Z0-9]+)+-[0-9]{3})""#).unwrap();
        let mut unmapped = Vec::new();
        for entry in walkdir::WalkDir::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))
            .into_iter()
            .flatten()
        {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.contains("autoresearch")
                || fname == "reconciler.rs"
                || p.to_string_lossy().contains("doctor")
            {
                continue;
            }
            if let Ok(txt) = std::fs::read_to_string(p) {
                for cap in rule_re.captures_iter(&txt) {
                    let code = &cap[1];
                    if classify_rule_tier(code) == RulePriorityTier::ErgonomicConvenience {
                        unmapped.push(format!("{fname}:{code}"));
                    }
                }
            }
        }
        assert!(
            unmapped.is_empty(),
            "All engine rule codes must map to a non-default RulePriorityTier, unmapped: {unmapped:?}"
        );
        assert_eq!(
            classify_rule_tier("REPO-SEP-001"),
            RulePriorityTier::SecurityAndPrivacy
        );
        // Same-file multi-tier and same-line same-tier collisions are both reconciled
        let f1 = Finding::new(
            "SEC-001",
            crate::findings::Severity::High,
            "sec",
            PathBuf::from("a.rs"),
            10,
        );
        let f2 = Finding::new(
            "ARCH-001",
            crate::findings::Severity::Medium,
            "arch",
            PathBuf::from("a.rs"),
            20,
        );
        let rep = reconcile_rule_contradictions(&[f1, f2]);
        assert_eq!(rep.conflicts_detected, 1);
    }
}
