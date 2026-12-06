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

fn is_security_rule_a(rule_code: &str) -> bool {
    rule_code.starts_with("SEC")
        || rule_code.starts_with("AUTH")
        || rule_code.starts_with("PII")
        || rule_code.starts_with("HTMX-002")
        || rule_code.starts_with("SEC-ALIGN")
        || rule_code.starts_with("BND-ENT")
        || rule_code.starts_with("BND-AIS-BLEED")
        || rule_code.starts_with("BND-REPO")
        || rule_code.starts_with("BND-PORTABLE-MCP")
        || rule_code.starts_with("HOST-ISO")
        || rule_code.starts_with("HEX-PORTS-PURITY")
        || rule_code.starts_with("FOUNDATION-DAG")
        || rule_code.starts_with("FOUNDATION-SYNC")
        || rule_code.starts_with("AIS-CORE-ZERO")
        || rule_code.starts_with("AIS-CORE-TOTAL")
        || rule_code.starts_with("AIS-EMPIRICAL")
        || rule_code.starts_with("SIM-GINA-PURGE")
        || rule_code.starts_with("SRV-CRI-CGROUP")
        || rule_code.starts_with("SRV-SELF-DEPLOY")
        || rule_code.starts_with("SRV-KUBELET-RESERVE")
        || rule_code.starts_with("SRV-PV-DOCKER")
        || rule_code.starts_with("SRV-SWAP-BOOT")
        || rule_code.starts_with("SRV-CRON")
        || rule_code.starts_with("HW-CGROUP-007")
        || rule_code.starts_with("K8S-VAP-AUTH")
        || rule_code.starts_with("SRV-CONSENSUS-005")
        || rule_code.starts_with("HW-SLA-WEIBULL")
        || rule_code.starts_with("SRV-PG-AMCHECK")
        || rule_code.starts_with("SYSTEMD-DYNAMIC-USER")
        || rule_code.starts_with("SRV-PAM-NO-SUDO")
        || rule_code.starts_with("TEST-ENV-MUTATION")
        || rule_code.starts_with("RECOURSE-ROUNDING")
        || rule_code.starts_with("DP-BUDGET-CANONICAL")
        || rule_code.starts_with("AUTORESEARCH-GRADIENT")
        || rule_code.starts_with("AUTO-CAPACITY-BUDGET")
        || rule_code.starts_with("SERVICE-AUTH-REPLAY")
        || rule_code.starts_with("SDK-HTTP-BOUND")
        || rule_code.starts_with("OAUTH-HTTP-BOUND")
        || rule_code.starts_with("HTTP-JSON-BOUND")
        || rule_code.starts_with("STRIPE-CONNECT-WEBHOOK")
        || rule_code.starts_with("OUTBOX-")
        || rule_code.starts_with("PAYMENT-INTENT-TERMINAL")
        || rule_code.starts_with("SIM-VENDOR-CSP")
        || rule_code.starts_with("AB-ACTIVE-HOLM")
        || rule_code.starts_with("AIS-ZERO-SELF-BLEED")
        || rule_code.starts_with("AIS-ROUND-PARITY")
        || rule_code.starts_with("AIS-SPLIT-BRAIN-LOCK")
        || rule_code.starts_with("CLEAN-SEP-9REPO")
        || rule_code.starts_with("GOV-THERMAL-CLOSEDLOOP")
        || rule_code.starts_with("SEC-ENTITY-BEARER")
        || rule_code.starts_with("INGRESS-ROUTE-BIJECTION")
        || rule_code.starts_with("SQLITE-TXN-IMMEDIATE")
        || rule_code.starts_with("WEB-AGENT-FEED-SAFE")
        || rule_code.starts_with("FORMAL-TLC-BOUND")
        || rule_code.starts_with("STAT-CAL-SPLIT")
        || rule_code.starts_with("REPO-BETA-ZERO-CLONE")
        || rule_code.starts_with("CLEAN-SEP-SIM-IN-RESEARCH")
        || rule_code.starts_with("INGRESS-CLOUDFLARED-BIJECTION")
        || rule_code.starts_with("AGENT-PUBLISH-FIREWALL")
        || rule_code.starts_with("BANDIT-PROPENSITY-BASELINE")
        || rule_code.starts_with("CAL-API-V1-V2")
        || rule_code.starts_with("SRV-GOV-TOKEN-MANDATORY")
        || rule_code.starts_with("CLEAN-SEP-SIM-NESTED")
        || rule_code.starts_with("PROTO-SYNC-STATUS")
        || rule_code.starts_with("PROTO-IPFS-HTTP-BOUND")
        || rule_code.starts_with("SQL-DDL-SINGLE-SOURCE")
        || rule_code.starts_with("PUBLISH-COVER-AND-CLAIM")
        || rule_code.starts_with("BANDIT-PLATFORM-SIMPLEX")
        || rule_code.starts_with("SRV-BETA-RAII-SWAP")
        || rule_code.starts_with("EDGE-WEBHOOK-HEADER-PARITY")
        || rule_code.starts_with("PROTO-NTP-RFC5905")
        || rule_code.starts_with("HTTP-LIMITED-COLLECT")
        || rule_code.starts_with("AGENT-FS-BOUNDED-READ")
        || rule_code.starts_with("DP-CROSS-SURFACE-SYBIL")
        || rule_code.starts_with("DP-EXPLICIT-COHORT")
        || rule_code.starts_with("PLAID-WEBHOOK-VERIFIER")
        || rule_code.starts_with("WEB-FORM-SHARED-FORWARDER")
        || rule_code.starts_with("WEB-DOCUMENSO-ENTITY-SLUG")
        || rule_code.starts_with("TWENTY-OBJECT-SCHEMA-PARITY")
        || rule_code.starts_with("K8S-ENTITY-NAMESPACE-ISOLATION")
        || rule_code.starts_with("WEB-ENTITY-FORM-PARITY")
        || rule_code.starts_with("WEB-AGENT-FEED-SAFE")
        || rule_code.starts_with("K8S-SABLIER-ZERO-REPLICA")
        || rule_code.starts_with("SRV-BETA-CANARY-SHA")
        || rule_code.starts_with("CAL-V2-ENVELOPE")
        || rule_code.starts_with("AI-SSRF-USERINFO")
        || rule_code.starts_with("MCP-2025-")
        || rule_code.starts_with("ENTITY-CELL-")
        || rule_code.starts_with("MAIL-TLS-IP-SNI")
        || rule_code.starts_with("BANDIT-")
        || rule_code.starts_with("AUTO-KEPLER-")
        || rule_code.starts_with("GRACEFUL-SHUTDOWN-WAL")
        || rule_code.starts_with("FORM-CHANNEL-PRESERVE")
        || rule_code.starts_with("DOCKER-PROVENANCE-SHA")
        || rule_code.starts_with("SBOM-NPM-LOCK")
        || rule_code.starts_with("AIS-MANIFEST-PARSE")
        || rule_code.starts_with("K8S-GRACE-PERIOD")
        || rule_code.starts_with("TISMING-DOMAIN-CONTRACT")
        || rule_code.starts_with("SQLITE-RETENTION-PRUNE")
        || rule_code.starts_with("MCP-2025-")
        || rule_code.starts_with("REQWEST-ERR-NO-URL-LEAK")
        || rule_code.starts_with("MCP-OUTBOUND-URL-GUARD")
        || rule_code.starts_with("TOKIO-SPAWN-BLOCKING")
        || rule_code.starts_with("AGENT-LOOP-UNIFIED")
        || rule_code.starts_with("MUTATION-PARTIAL-OUTCOMES")
        || rule_code.starts_with("MAIL-RFC5321-DOTSTUFF")
        || rule_code.starts_with("MAIL-IMAP-NO-CRED-ECHO")
        || rule_code.starts_with("KEYRING-ENTITY-PRECEDENCE")
        || rule_code.starts_with("MEET-JITSI-HOST-AND-MODE")
        || rule_code.starts_with("DOCUMENSO-ENTITY-DOMAIN")
        || rule_code.starts_with("SECRETARY-DRAFT-COMPLETION-SCOPE")
        || rule_code.starts_with("WEBHOOK-BG-SHUTDOWN-DRAIN")
        || rule_code.starts_with("STAT-EXACT-BINOMIAL")
        || rule_code.starts_with("AIS-WALKDIR-SUBTREE-PRUNE")
        || rule_code.starts_with("AGENT-BOOT-JITTER-AND-CADENCE")
        || rule_code.starts_with("AGENT-GITHUB-REMOTE-GROUNDED")
        || rule_code.starts_with("SABLIER-SLIDING-SESSION")
        || rule_code.starts_with("MAIL-BULK-SPAM-DEMOTE")
        || rule_code.starts_with("CRM-METADATA-SELF-HEAL")
        || rule_code.starts_with("CAL-SIGNED-WEBHOOK")
        || rule_code.starts_with("SRV-WEBSITE-DEPLOY-CGROUP")
        || rule_code.starts_with("FOUNDATION-GIT-REV-FRESHNESS")
        || rule_code.starts_with("FOUNDATION-LOCKFILE-PARITY")
        || rule_code.starts_with("AIS-MCP-ROOT-PARITY")
        || rule_code.starts_with("HTTP-IDEMPOTENCY-SPEC")
        || rule_code.starts_with("OUTBOX-RATE-DEFER")
        || rule_code.starts_with("BANDIT-CAUSAL-CONSERVATION")
        || rule_code.starts_with("STAT-STRATIFIED-BY")
        || rule_code.starts_with("WEB-STREAM-AND-REDIS")
        || rule_code.starts_with("SEC-GDPR-HMAC-SALT")
        || rule_code.starts_with("EDGE-REPLAY-ATTESTATION-PARITY")
        || rule_code.starts_with("CONSISTENCY-FENCED-RELEASE")
        || rule_code.starts_with("KEPLER-PER-DIE-SLEW-FENCEPOST")
        || rule_code.starts_with("AUTORESEARCH-MULTISEED-HOLDOUT")
        || rule_code.starts_with("TWENTY-METADATA-GQL-STRICT")
        || rule_code.starts_with("MAIL-RSPAMD-RFC3834-DEMOTE")
        || rule_code.starts_with("CAL-JITSI-JWT-AND-MEET-META")
        || rule_code.starts_with("TRAEFIK-PRIORITY-AND-WEBHOOK-SCOPE")
        || rule_code.starts_with("EDGE-FAILOVER-AGENT-WEBHOOK-BUFFER")
        || rule_code.starts_with("TELEMETRY-SIGNAL-NOISE-CALIBRATION")
        || rule_code.starts_with("BRAND-CROSS-BLEED")
        || rule_code.starts_with("PROTO-VENDOR-AGNOSTIC")
        || rule_code.starts_with("HTTP-AUTH-RFC9110-BEARER")
        || rule_code.starts_with("AI-PROMPT-REDACT-AND-IMDS")
        || rule_code.starts_with("WEB-SSR-BOUNDED-FETCH")
        || rule_code.starts_with("CRYPTO-MERKLE-RFC9162")
        || rule_code.starts_with("PROTO-MASTER-LAW-DOMAIN-AND-HLC")
        || rule_code.starts_with("STAT-DELONG-AND-MURPHY")
        || rule_code.starts_with("FOUNDATION-ISOLATION-TOTALITY")
        || rule_code.starts_with("SESSION-EXPIRY-AND-FK-CASCADE")
        || rule_code.starts_with("MIGRATION-UNCOMPILED-ORPHAN")
        || rule_code.starts_with("RATE-LIMIT-EXT-IPV6-AND-METHOD")
        || rule_code.starts_with("NOMT-SIDECAR-FAILCLOSED-AND-TIMEOUT")
        || rule_code.starts_with("WEB-STANDALONE-FORM-RELAY")
        || rule_code.starts_with("AIS-MUTATION-QUOTE-AWARE")
        || rule_code.starts_with("PROTO-MASTER-LAW-TOTAL-PARITY")
        || rule_code.starts_with("SIM-GENOME-LOCUS-BIJECTION")
        || rule_code.starts_with("SIM-DOCAS-GERSHGORIN")
        || rule_code.starts_with("CUSTODY-FIREWALL-ENUM-PARITY")
        || rule_code.starts_with("FC-GINA-CELLGEMMA")
        || rule_code.starts_with("SRV-VRAM-BUDGET")
        || rule_code.starts_with("BIO-PERTURB-RESIDUAL")
        || rule_code.starts_with("STAT-MULTI-GENE-FDR")
        || rule_code.starts_with("BIO-PDE-BOUNDARY-HONESTY")
        || rule_code.starts_with("BIO-CELLGEMMA-DECODER-CONTRACT")
        || rule_code.starts_with("SIM-HOSTED-AUTH-FAILCLOSED")
        || rule_code.starts_with("CLEAN-SEP-SIM-ZERO-COMMERCIAL-ORIGIN")
        || rule_code.starts_with("SEC-AUTH-JWT-ERR-ORACLE")
        || rule_code.starts_with("AI-SSRF-USERINFO")
        || rule_code.starts_with("MCP-2025-SPEC-AUTH")
        || rule_code.starts_with("CARGO-CONFIG-PROFILE-SHADOW")
        || rule_code.starts_with("RUST-WORKSPACE-LINTS-PARITY")
        || rule_code.starts_with("CARGO-DENY-HAKARI-INTEGRITY")
        || rule_code.starts_with("DP-ALIAS-CONSOLIDATION")
        || rule_code.starts_with("SQL-FIN-NO-FLOAT-CAST")
}

fn is_security_rule_b(rule_code: &str) -> bool {
    rule_code.starts_with("SQL-DLQ-")
        || rule_code.starts_with("WEB-SOVEREIGN-URL-ALLOWLIST")
        || rule_code.starts_with("FOUNDATION-LOCKFILE-HEAD-PARITY")
        || rule_code.starts_with("FOUNDATION-BIDIRECTIONAL-PARITY")
        || rule_code.starts_with("FOUNDATION-AIS-PARITY")
        || rule_code.starts_with("DB-WORKSPACE-")
        || rule_code.starts_with("DB-WAL-CHECKPOINT-")
        || rule_code.starts_with("DP-DELTA-CEILING-")
        || rule_code.starts_with("DP-STATELESS-SCORE-")
        || rule_code.starts_with("FL-STORE-WAL-")
        || rule_code.starts_with("CRM-DEFAULT-DENY-")
        || rule_code.starts_with("CRM-POLYGLOT-")
        || rule_code.starts_with("WEB-BOUNDED-FORM-")
        || rule_code.starts_with("WORKFLOW-TRIGGER-RUNNER-")
        || rule_code.starts_with("HTTP-PROMOTER-")
        || rule_code.starts_with("RUST-SPSC-")
        || rule_code.starts_with("SYSTEMD-AI-")
        || rule_code.starts_with("VAULT-LOGROTATE-")
        || rule_code.starts_with("VAULT-NETNS-")
        || rule_code.starts_with("HTTP-NETNS-")
        || rule_code.starts_with("PROM-ALERT-")
        || rule_code.starts_with("DR-VAULT-")
        || rule_code.starts_with("DR-RPO-")
        || rule_code.starts_with("PNPM-")
        || rule_code.starts_with("SRV-VERIFY-")
        || rule_code.starts_with("SRV-HEARTBEAT-")
        || rule_code.starts_with("SRV-UFW-")
        || rule_code.starts_with("DB-PRAGMA-FK-RESTORE")
        || rule_code.starts_with("SCHEMA-QUERY-COLUMN-BIJECTION")
        || rule_code.starts_with("IMAP-LITERAL-FRAMING")
        || rule_code.starts_with("BANDIT-INTERVENTIONAL-PROPENSITY")
        || rule_code.starts_with("SQLITE-CELL-COMPLETE-LIFECYCLE")
        || rule_code.starts_with("SOCIAL-NO-HARDCODED-TIMESTAMP")
        || rule_code.starts_with("MCP-ORIGIN-URL-PARSE-AND-JSONRPC")
        || rule_code.starts_with("JITSI-JWT-SUB-XMPP-DOMAIN")
        || rule_code.starts_with("CAL-WEBHOOK-STRICT-TRIGGER")
        || rule_code.starts_with("SECRETARY-ARCHIVE-0600-ATOMIC")
        || rule_code.starts_with("AIS-SCAN-JSON-COMPLETE-FINDINGS")
        || rule_code.starts_with("KEYRING-STRICT-ENTITY-ISOLATION")
        || rule_code.starts_with("MCP-TRANSPORT-PARITY")
        || rule_code.starts_with("SSRF-CGNAT-AND-RPC-ALLOWLIST")
        || rule_code.starts_with("STAT-MARTINGALE-SIMPLEX-CONSERVATION")
        || rule_code.starts_with("SQLITE-SINGLE-HANDLE-AND-TASK-KIND")
        || rule_code.starts_with("SBOM-CARGO-LOCK-PARITY")
        || rule_code.starts_with("TWENTY-SCHEMA-PAYLOAD-BIJECTION")
        || rule_code.starts_with("SECRETARY-CRM-SOLE-MEDIATOR")
        || rule_code.starts_with("TWENTY-WEBHOOK-ECHO-GUARD")
        || rule_code.starts_with("CRM-REPORT-IDEMPOTENT-DEDUP")
        || rule_code.starts_with("CRM-ACTIVITY-QUEUE-NON-STARVATION")
        || rule_code.starts_with("MEET-ENTITY-ISOLATION-AND-ROOM-GUARD")
        || rule_code.starts_with("MAIL-RFC7489-PUBLIC-SUFFIX-ALIGN")
        || rule_code.starts_with("CLOUDRUN-PNPM11-AND-ENV-PRESERVE")
        || rule_code.starts_with("DID-W3C-CASE-AND-SINGLE-SOURCE")
        || rule_code.starts_with("JWS-RFC8725-ALG-AND-SECRET-ISOLATION")
        || rule_code.starts_with("DB-CONNECT-HARDENED-FAIL-CLOSED")
        || rule_code.starts_with("WEB-CLIENT-SERVER-DAL-SEPARATION")
        || rule_code.starts_with("TTL-LIVE-SCHEMA-AND-NULLIFIER-IMMUTABILITY")
        || rule_code.starts_with("STAT-AB-CTRL-FLOOR-AND-AGG")
        || rule_code.starts_with("DOCKER-CHEF-TARGET-CACHE-PARITY")
        || rule_code.starts_with("AIS-MCP-AND-SCAN-PARITY")
        || rule_code.starts_with("ENTITY-CELL-SPLITBRAIN")
        || rule_code.starts_with("MAIL-TLS-IP-SNI")
        || rule_code.starts_with("BANDIT-PHIPSON-SMYTH")
        || rule_code.starts_with("SH-HEREDOC-BARE-CONF")
        || rule_code.starts_with("SRV-DEPLOY-CGROUP-CRI")
        || rule_code.starts_with("SRV-GOV-BOUNDED")
        || rule_code.starts_with("SRV-GOV-WIRE-HEADER")
        || rule_code.starts_with("MIGRATION-ZERO-DEAD-RESIDUE")
        || rule_code.starts_with("OUTBOX-DOCUMENSO-BYPASS-DAG")
        || rule_code.starts_with("TRAEFIK-MEDIA-HASH-REGEX")
        || rule_code.starts_with("BANDIT-SNIPS-CONSERVATION")
        || rule_code.starts_with("STAT-NESTED-INNER-SCALE")
        || rule_code.starts_with("LANG-RUST-SHELL-ALLOWLIST")
        || rule_code.starts_with("PROTO-IMAP-BOUNDED-HONEST")
        || rule_code.starts_with("STAT-BANDIT-FINITE")
        || rule_code.starts_with("BND-PROD-BETA-NETPOL")
        || rule_code.starts_with("SEC-UNIVERSAL-SCRIPT-SAFE")
        || rule_code.starts_with("COMMERCIAL-CARGO-DAG")
        || rule_code.starts_with("FOUNDATION-SYNC")
        || rule_code.starts_with("COOKIE-RFC6265")
        || rule_code.starts_with("SEC-HTTP-RANGE")
        || rule_code.starts_with("AUTO-")
        || rule_code.starts_with("AIS-")
        || rule_code.starts_with("K8S-")
        || rule_code.starts_with("RAW-HTTP")
        || rule_code.starts_with("RUST-UNSAFE")
        || rule_code.starts_with("FS-ATOMIC")
        || rule_code.starts_with("DOCKER-SEC")
        || rule_code.starts_with("SRV-EBPF")
        || rule_code.starts_with("CF-TOKEN")
        || rule_code.starts_with("REPO-SEP")
        || rule_code.starts_with("DOCKER-DIGEST")
        || rule_code.starts_with("SRV-CNI")
        || rule_code.starts_with("SRV-CONSENSUS")
        || rule_code.starts_with("SRV-DO-GATE")
        || rule_code.starts_with("SRV-CGROUP")
        || rule_code.starts_with("SRV-AUTH-ENV")
        || rule_code.starts_with("SRV-EBPF-EXEC")
        || rule_code.starts_with("SRV-EBPF-DROP")
        || rule_code.starts_with("DR-SANDBOX")
        || rule_code.starts_with("SRV-SQL-CLI")
        || rule_code.starts_with("SRV-SQLITE-LOCK")
        || rule_code.starts_with("SEC-MEM")
        || rule_code.starts_with("SEC-ARGV")
        || rule_code.starts_with("SYSTEMD-SWAP")
        || rule_code.starts_with("PROM-ATOMIC")
        || rule_code.starts_with("AST-SECRET")
        || rule_code.starts_with("AST-CRYPTO")
        || rule_code.starts_with("CRYPTO-")
        || rule_code.starts_with("AST-SSRF")
        || rule_code.starts_with("AST-NET-ACCEPT")
        || rule_code.starts_with("JWT-")
        || rule_code.starts_with("PATH-TRAV")
        || rule_code.starts_with("AGENT-SQL")
        || rule_code.starts_with("MCP-")
        || rule_code.starts_with("TAINT-")
        || rule_code.starts_with("TOCTOU-")
        || rule_code.starts_with("HTTP-BOUND")
        || rule_code.starts_with("HTTP-WIRE-")
        || rule_code.starts_with("VAULT-UNSEAL-PROM-")
        || rule_code.starts_with("SRV-HOST-CONFIG-FULL-")
        || rule_code.starts_with("SRV-INFRA-SHELL-")
        || rule_code.starts_with("HTTP-ALERT-BRIDGE-")
        || rule_code.starts_with("MEET-RECORDINGS-SUBDIR-")
        || rule_code.starts_with("DR-COLD-CONFIG-")
        || rule_code.starts_with("SSRF-")
        || rule_code.starts_with("HTTP-NO-UNBOUNDED-")
        || rule_code.starts_with("OAUTH-")
        || rule_code.starts_with("WEBHOOK-")
        || rule_code.starts_with("SMTP-")
        || rule_code.starts_with("MAIL-")
        || rule_code.starts_with("EDGE-")
        || rule_code.starts_with("WEB-")
        || rule_code.starts_with("INGRESS-MULTI-ENTITY-")
        || rule_code.starts_with("JWS-")
        || rule_code.starts_with("DID-")
        || rule_code.starts_with("CVSS-")
        || rule_code.starts_with("OSV-")
        || rule_code.starts_with("SUBSTRATE-")
        || rule_code.starts_with("CANARY-")
        || rule_code.starts_with("AI-CLAIM-")
        || rule_code.starts_with("CASCADE-")
        || rule_code.starts_with("ENTITY-CASCADE-")
        || rule_code.starts_with("NO-LEGACY-")
        || rule_code.starts_with("DOCKER-")
        || rule_code.starts_with("UDEV-")
        || rule_code.starts_with("SECRETARY-")
        || rule_code.starts_with("CAL-")
        || rule_code.starts_with("TWENTY-")
        || rule_code.starts_with("KEYRING-")
        || rule_code.starts_with("JITSI-")
        || rule_code.starts_with("AST-SHARED-")
        || rule_code.starts_with("RUST-WORKSPACE-")
        || rule_code.starts_with("CARGO-")
        || rule_code.starts_with("FOUNDATION-")
        || rule_code.starts_with("SOCIAL-IG-SSRF-")
        || rule_code.starts_with("SQLITE-")
        || rule_code.starts_with("DOVECOT-")
        || rule_code.starts_with("IMAP-")
        || rule_code.starts_with("HTTP-BEARER-")
        || rule_code.starts_with("MEET-")
        || rule_code.starts_with("AGENT-")
        || rule_code.starts_with("AI-EXTERNAL-")
        || rule_code.starts_with("AI-LOCAL-")
        || rule_code.starts_with("AI-GSD-")
        || rule_code.starts_with("LEGAL-")
        || rule_code.starts_with("PLAID-")
        || rule_code.starts_with("FS-RENAME-")
        || rule_code.starts_with("STEWARD-")
        || rule_code.starts_with("GIT-HOOK-")
        || rule_code.starts_with("PRECOMMIT-")
        || rule_code.starts_with("CI-ENFORCER-")
        || rule_code.starts_with("HEALTH-")
        || rule_code.starts_with("BND-BETA-")
        || rule_code.starts_with("BND-SPLIT-")
        || rule_code.starts_with("CLEAN-SEP-")
        || rule_code.starts_with("DR-RAID0-")
        || rule_code.starts_with("DR-DLQ-")
        || rule_code.starts_with("AI-PROMPT-FENCE-")
        || rule_code.starts_with("SRV-RPO-")
        || rule_code.starts_with("SRV-PITR-")
        || rule_code.starts_with("SRV-STONITH-")
        || rule_code.starts_with("SRV-HOST-")
        || rule_code.starts_with("SRV-LEGACY-")
        || rule_code.starts_with("SRV-PG-")
        || rule_code.starts_with("SRV-AGENT-")
        || rule_code.starts_with("SRV-BUILD-")
        || rule_code.starts_with("SRV-DEPLOY-")
        || rule_code.starts_with("SRV-DR-")
        || rule_code.starts_with("SRV-FIXED-")
        || rule_code.starts_with("SRV-GOV-")
        || rule_code.starts_with("SRV-K3S-")
        || rule_code.starts_with("SRV-LLAMA-")
        || rule_code.starts_with("SRV-MAINT-")
        || rule_code.starts_with("SRV-ONESHOT-")
        || rule_code.starts_with("SRV-POLICY-")
        || rule_code.starts_with("SRV-PROMOTER-")
        || rule_code.starts_with("SRV-SYSTEMD-")
        || rule_code.starts_with("SRV-UPS-")
        || rule_code.starts_with("SRV-WAL-")
        || rule_code.starts_with("SRV-WEB-")
        || rule_code.starts_with("SRV-ENTITY-")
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
        || rule_code.starts_with("GPU-")
        || rule_code.starts_with("GOV-")
        || rule_code.starts_with("SABLIER-")
        || rule_code.starts_with("CGROUP-MEMORY-HIGH-")
        || rule_code.starts_with("ASYNC-DAEMON-")
        || rule_code.starts_with("TOKIO-ASYNC-")
        || rule_code.starts_with("EBPF-RUST2018-")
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
        || rule_code.starts_with("SYSTEMD-ONESHOT-")
        || rule_code.starts_with("SYSTEMD-ROOT-")
        || rule_code.starts_with("PROM-CRITICAL-")
        || rule_code.starts_with("DOCKER-MEET-")
        || rule_code.starts_with("DOCKER-COMPOSE-")
    {
        RulePriorityTier::SecurityAndPrivacy
    } else if rule_code.starts_with("DDIA")
        || rule_code.starts_with("MIGRATE")
        || rule_code.starts_with("APOLLO-")
        || rule_code.starts_with("STRIPE-")
        || rule_code.starts_with("CRM-")
        || rule_code.starts_with("SIM-CATALOG-")
        || rule_code.starts_with("TWENTY-")
        || rule_code.starts_with("COLD-SATELLITE-")
        || rule_code.starts_with("EOD-ROLLUP-")
        || rule_code.starts_with("RESEARCH-")
        || rule_code.starts_with("SOCIAL-")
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
