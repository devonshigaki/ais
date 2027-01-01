//! Native Rust Wire-Compatible Unity Ontology Engine (`unitycatalog/unitycatalog@ontology`)
//!
//! Pure-Rust (zero rusqlite/JVM) implementation matching the Unity Catalog Ontology
//! OpenAPI 3.0 & MCP JSON-RPC 2.0 contract (`OntologyTools.java` + `KeywordRanker.java`):
//! - Flat Domains (`eng-ais`, `eng-product`, `eng-services`, `telemetry-ops`, `research-distilled`)
//! - Modeled Knowledge (Gold `PageRecord`: `DRAFT` | `PUBLISHED`, `DEFAULT` | `CLASS` | `PROPERTY` | `RELATIONSHIP`)
//! - Learned Knowledge (Bronze `SnippetRecord` synced via atomic `SyncRun` with `fail_safe_share = 0.50`)
//! - Governed MCP tools (`ontology_search`, `ontology_get_asset_info`, `ontology_list_domains`,
//!   `ontology_create_page` [always DRAFT], `ontology_submit_feedback`)

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const FAIL_SAFE_DROP_SHARE: f64 = 0.50;
pub const MAX_ONTOLOGY_SEARCH_RESULTS: usize = 3;
pub const MAX_ONTOLOGY_SUMMARY_CHARS: usize = 460;
pub const MIN_ONTOLOGY_HIT_SCORE: f64 = 50.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PageState {
    Draft,
    Published,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PageType {
    Default,
    Class,
    Property,
    Relationship,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetLink {
    pub asset_type: String, // "table" | "url" | "page"
    pub asset_id: String,
    #[serde(default = "default_link_category")]
    pub category: String, // "RELATED_ASSETS" | "SOURCE" | "DATA_MAPPING"
}

fn default_link_category() -> String {
    "RELATED_ASSETS".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RiceAssetMetadata {
    #[serde(default = "default_domain_tier")]
    pub domain_tier: String,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub blast_radius_id: String,
    #[serde(default)]
    pub owner: String,
}

fn default_domain_tier() -> String {
    "tier_2_internal".to_string()
}

impl RiceAssetMetadata {
    #[must_use]
    pub fn tier_multiplier(&self) -> f32 {
        match self.domain_tier.trim() {
            "tier_0_critical" => 1.25,
            "tier_1_product" => 1.10,
            "tier_3_experimental" => 0.85,
            _ => 1.00,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRecord {
    pub id: String,
    pub tag_key: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub pallet_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRecord {
    pub name: String,
    pub domain: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub content: String,
    pub state: PageState,
    #[serde(default = "default_page_type")]
    pub page_type: PageType,
    #[serde(default)]
    pub synonyms: Vec<String>,
    #[serde(default)]
    pub linked_assets: Vec<AssetLink>,
    #[serde(default)]
    pub rice_meta: RiceAssetMetadata,
    #[serde(default = "default_epistemic_page")]
    pub epistemic_tier: String,
    #[serde(default)]
    pub updated_at_unix: u64,
}

fn default_page_type() -> PageType {
    PageType::Default
}
fn default_epistemic_page() -> String {
    "GOVERNED_PAGE".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetRecord {
    pub id: String,
    pub source_id: String,
    pub domain: String,
    pub title: String,
    pub body_markdown: String,
    #[serde(default)]
    pub synonyms: Vec<String>,
    #[serde(default)]
    pub linked_assets: Vec<AssetLink>,
    #[serde(default = "default_epistemic_snippet")]
    pub epistemic_tier: String,
    #[serde(default)]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub created_at_unix: u64,
}

fn default_epistemic_snippet() -> String {
    "LEARNED_SNIPPET".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackEntry {
    pub id: String,
    pub kind: String,
    pub rating: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedbackRecord {
    #[serde(default)]
    pub user_question: String,
    #[serde(default)]
    pub search_query: String,
    #[serde(default)]
    pub feedback: Vec<FeedbackEntry>,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OntologySearchHit {
    pub id: String,
    pub kind: String,
    pub domain: String,
    pub state: String,
    pub epistemic_tier: String,
    pub title: String,
    pub summary: String,
    pub score: f64,
    pub linked_assets: Vec<AssetLink>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        format!("item-{}", unix_now())
    } else {
        trimmed.chars().take(72).collect()
    }
}

pub fn ontology_dir(root: &Path) -> PathBuf {
    root.join(".ais").join("ontology")
}

fn load_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<T>(l.trim()).ok())
        .collect()
}

fn write_jsonl_atomic<T: Serialize>(path: &Path, rows: &[T]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir ontology: {e}"))?;
    }
    let mut buf = String::new();
    for r in rows {
        let line = serde_json::to_string(r).map_err(|e| format!("serialize ontology: {e}"))?;
        buf.push_str(&line);
        buf.push('\n');
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, buf.as_bytes()).map_err(|e| format!("write tmp ontology: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename ontology: {e}"))
}

pub fn ensure_default_ontology_seeded(root: &Path) {
    let dir = ontology_dir(root);
    let _ = fs::create_dir_all(&dir);
    let domains_path = dir.join("domains.json");
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&domains_path)
    {
        let domains = vec![
            DomainRecord {
                id: "eng-ais".into(),
                tag_key: "eng-ais".into(),
                subtitle: "AIS Core Verifiers, RICE & Lean 4".into(),
                description: "Deterministic verification gates, P10 CST rules, Lean 4 proofs, and RICE contracts.".into(),
                pallet_kind: "core".into(),
            },
            DomainRecord {
                id: "eng-product".into(),
                tag_key: "eng-product".into(),
                subtitle: "Commercial Product Apps".into(),
                description: "FreshCredit, Zaplit, Tisming, FreshProtocol, and Research invariants.".into(),
                pallet_kind: "product".into(),
            },
            DomainRecord {
                id: "eng-services".into(),
                tag_key: "eng-services".into(),
                subtitle: "Infrastructure & Agent Services".into(),
                description: "shigaki-srv K3s/systemd/GPU governor and agent runtime invariants.".into(),
                pallet_kind: "services".into(),
            },
            DomainRecord {
                id: "telemetry-ops".into(),
                tag_key: "telemetry-ops".into(),
                subtitle: "PostHog & Grail/Prometheus Signals".into(),
                description: "Distilled funnel anomalies, eBPF pressure, and OTel gateway spans.".into(),
                pallet_kind: "telemetry".into(),
            },
            DomainRecord {
                id: "research-distilled".into(),
                tag_key: "research-distilled".into(),
                subtitle: "Verified Research Catalog".into(),
                description: "SHA-256 manifest-attested simulation findings for content grounding.".into(),
                pallet_kind: "research".into(),
            },
            DomainRecord {
                id: "finops-gov".into(),
                tag_key: "finops-gov".into(),
                subtitle: "Tokenomics, Credits & Governance".into(),
                description: "Multi-cloud credit burn corridor, staggered hedging, and Value x Yield counterweights.".into(),
                pallet_kind: "services".into(),
            },
        ];
        if let Ok(txt) = serde_json::to_string_pretty(&domains) {
            let _ = std::io::Write::write_all(&mut f, txt.as_bytes());
        }
    }
    let pages_path = dir.join("pages.jsonl");
    let now = unix_now();
    let mut seed_pages = default_builtin_pages(now);
    seed_pages.extend(extra_builtin_pages(now));
    let mut existing: Vec<PageRecord> = load_jsonl(&pages_path);
    let existing_names: HashSet<String> = existing.iter().map(|p| p.name.clone()).collect();
    let mut added = false;
    for p in seed_pages {
        if !existing_names.contains(&p.name) {
            existing.push(p);
            added = true;
        }
    }
    if added || !pages_path.exists() {
        let _ = write_jsonl_atomic(&pages_path, &existing);
    }
}

/// Validates that every built-in `GOVERNED_PAGE` belongs to a registered domain and
/// has non-empty `linked_assets` pointing to real `file://` paths when `repo_root` is provided.
#[must_use]
pub fn validate_builtin_ontology_freshness(repo_root: Option<&Path>) -> Vec<String> {
    let valid_domains: HashSet<&str> = [
        "eng-ais",
        "eng-product",
        "eng-services",
        "telemetry-ops",
        "research-distilled",
        "finops-gov",
    ]
    .into_iter()
    .collect();
    let now = unix_now();
    let mut pages = default_builtin_pages(now);
    pages.extend(extra_builtin_pages(now));
    let mut issues = Vec::new();
    for p in pages {
        if !valid_domains.contains(p.domain.as_str()) {
            issues.push(format!("{}: unregistered domain '{}'", p.name, p.domain));
        }
        if let Some(root) = repo_root {
            for link in &p.linked_assets {
                if let Some(rel) = link.asset_id.strip_prefix("file://") {
                    if !root.join(rel).exists() {
                        issues.push(format!("{}: stale asset '{rel}'", p.name));
                    }
                }
            }
        }
    }
    issues
}

fn default_builtin_pages(now: u64) -> Vec<PageRecord> {
    vec![
        PageRecord {
            name: "pages/ai-gateway-span-invariants".into(),
            domain: "eng-services".into(),
            title: "ai_gateway.rs Non-1-Hop AST Span Invariants".into(),
            description: "Required inline symbols inside ai_chat_completions for AIS r89/r90/w67".into(),
            content: "Keep Body::from_stream, \"no-transform\", run_streaming_ai_chat, split_browsing_context_and_compact_catalog, append_ephemeral_context_to_last_user, and is_burst_preempt_or_queue_err inside fn ai_chat_completions; keep cal-org/sign-org satellite maps and ONTOLOGY_MCP_ENABLED check.".into(),
            state: PageState::Published,
            page_type: PageType::Class,
            synonyms: vec!["ai_chat_completions".into(), "ai_gateway.rs".into(), "blocked_injection_response".into(), "retrieve_hybrid_rag_context".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-service/src/ai_gateway.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:agent-service".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/local-llm-router-ctx".into(),
            domain: "eng-services".into(),
            title: "llama-server Router /props Zero n_ctx & MoE Burst Order".into(),
            description: "Router mode /props returns n_ctx=0; prefer 3B-active MoE over spilled 14B".into(),
            content: "In llama-server router mode (:8090/:8094), GET /props returns default_generation_settings.n_ctx=0; filter n_ctx > 0 before dividing by slots. On <48 GiB hosts, resolve_burst_model prefers qwen35-35b-a3b / qwen36-35b-a3b / qwen3-coder-30b-a3b over spilled dense qwen3-14b, and resolve_heavy_moe_local_model ranks qwen35-35b-a3b / qwen36-35b-a3b ahead of 262k.".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["probe_ctx_limit".into(), "resolve_heavy_moe_local_model".into(), "resolve_burst_model".into(), "gemini.rs".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-loop/src/external_models.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:agent-loop".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/sqlite-wal-4mib".into(),
            domain: "eng-ais".into(),
            title: "SQLite WAL Bounded Journal Size Limit & busy_timeout".into(),
            description: "PRAGMA journal_mode=WAL must pair with bounded PRAGMA journal_size_limit (1 MiB..=16 MiB, default 4194304)".into(),
            content: "Every SQLite store using PRAGMA journal_mode=WAL; must set PRAGMA journal_size_limit within 1 MiB..=16 MiB (default 4194304 or repo consensus, never 67108864) and checked conn.busy_timeout(Duration::from_millis(5000)).".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["journal_mode=WAL".into(), "journal_size_limit".into(), "busy_timeout".into(), "StepJournal".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/socialmedia-agent/src/lib.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:socialmedia-agent".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
    ]
}

fn extra_builtin_pages(now: u64) -> Vec<PageRecord> {
    let mut out = vec![
        PageRecord {
            name: "pages/sqlite-tenant-upsert".into(),
            domain: "eng-services".into(),
            title: "Multi-Tenant SQLite Upsert Entity Guard & 7d Trace Retention".into(),
            description: "ON CONFLICT DO UPDATE SET checks entity ownership & rows_affected > 0".into(),
            content: "All ON CONFLICT(...) DO UPDATE SET writes on entity-scoped cell.db tables (including ontology_pages) must append WHERE <table_name>.entity = excluded.entity and error if affected == 0. prune_stale_cell_tables prunes ai_trace_spans older than 7 * 86_400.".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["ontology_pages".into(), "ai_trace_spans".into(), "SQL-UPSERT-TENANT-AUTO".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-core/src/cell_store.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:agent-core".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/autocode-converge-rice".into(),
            domain: "eng-ais".into(),
            title: "Autocode Converged Backlog, Constrained Frontier & Oscillation Guard".into(),
            description: "autocode.rs uses --converge, frontier_constrained_tools, check_task_budget & StallDetector".into(),
            content: "resolve_task_from_ais_backlog must pass --converge to ais backlog; run_tool_loop checks check_task_budget(run_id, max_task_usd); StallDetector exposes record_state_turn; BacklogQuarantine::open deletes stale inflight_pre_compile_strike; frontier_constrained_tools filters out read_file | search_code.".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["resolve_task_from_ais_backlog".into(), "--converge".into(), "frontier_constrained_tools".into(), "check_task_budget".into(), "record_state_turn".into(), "inflight_pre_compile_strike".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-loop/src/autocode.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_1_product".into(), deprecated: false, blast_radius_id: "crate:agent-loop".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/twenty-crm-partial-indexes".into(),
            domain: "eng-product".into(),
            title: "Twenty CRM Partial Indexes, Dashboard Hash Stability & Redis AOF".into(),
            description: "Keep semantic_dashboard_snapshot_sha256 invariant to CPU/RSS counters and Redis AOF non-blocking".into(),
            content: "Twenty CRM custom objects (_blogDraft, _socialPost, person) use cursor pagination where deletedAt IS NULL, adaptive Extended->Core projected POST /graphql with /rest/ fallback, and batched phone-reveal lookups. semantic_dashboard_snapshot_sha256 strips '- Updated:' and '- Resources (' lines; maintain_twenty_timeline_activity cascade-prunes stale >30d idle agentChatThread rows and expires machine-telemetry diffs after 7d; satellite-redis sets --appendfsync no.".into(),
            state: PageState::Published,
            page_type: PageType::Relationship,
            synonyms: vec!["semantic_dashboard_snapshot_sha256".into(), "fresh_ps_val".into(), "blogDraft".into(), "timelineActivity".into(), "satellite-redis".into(), "appendfsync".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-service/src/scheduler.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_1_product".into(), deprecated: false, blast_radius_id: "crate:agent-service".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
    ];
    out.extend([
        PageRecord {
            name: "pages/posthog-route-ast".into(),
            domain: "telemetry-ops".into(),
            title: "PostHog Route-to-AST Exception & Funnel Mapping".into(),
            description: "Map PostHog $exception/$pageview pathname routes to entity-agnostic source paths".into(),
            content: "poll_posthog_project_telemetry maps pathname routes via resolve_posthog_pathname_to_source_file using apps/web/app/{trimmed}/page.tsx (never commercial product paths inside standalone agents).".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["POSTHOG-EXCEPTION-001".into(), "POSTHOG-FUNNEL-DROPOFF-001".into(), "resolve_posthog_pathname_to_source_file".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-loop/src/sensors.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_1_product".into(), deprecated: false, blast_radius_id: "crate:agent-loop".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/grail-ebpf-kswapd-pressure".into(),
            domain: "telemetry-ops".into(),
            title: "Grail eBPF kswapd0 Pressure & Cgroup Telemetry".into(),
            description: "Emit kswapd0 reclaim alerts only under true mem_avail_mib < 6144 or psi_mem > 0.5 pressure".into(),
            content: "shigaki_ebpf.prom exports cgroup memory.high/psi_mem and kswapd0 reclaim alerts strictly when mem_avail_mib < 6144 || ctr.kswapd_swap_allocs > 0 || psi_mem > 0.5; ais converge-signals ingests GRAIL-CGROUP-PRESSURE-001 with 7-day TTL.".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["ebpf_trace".into(), "kswapd0".into(), "psi_mem".into(), "GRAIL-CGROUP-PRESSURE-001".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/shigaki-srv/src/ebpf_trace.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_1_product".into(), deprecated: false, blast_radius_id: "crate:shigaki-srv".into(), owner: "pallet:sovereign-srv".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/multicloud-credit-egress-and-switch".into(),
            domain: "finops-gov".into(),
            title: "Reversible Inference Switch, Multi-Cloud Credits & 3-Ledger Separation".into(),
            description: "Route Google Gemini 4 / Azure / Bedrock credits before 2027-03-05 with PII isolation".into(),
            content: "SovereignInferenceMode switches Cascading <-> FrontierDirect. resolve_active_cloud_credit_endpoints checks now_unix < exp (CREDIT_DEADLINE_MARCH_5_2027_UNIX), enforces BEDROCK_ACTIVATE_ELIGIBLE_MODELS prefix matching, sanitizes via sanitize_for_external_llm, and keeps Support/Secretary/Lead raw corpora on chassis loopback. ServerFinOpsReport, AgentEconomicsReport, and AisAttributionReport are strictly non-commingled; evaluate_credit_burn_corridor caps daily burst at target_daily * 2.0.".into(),
            state: PageState::Published,
            page_type: PageType::Class,
            synonyms: vec!["SovereignInferenceMode".into(), "FrontierDirect".into(), "CREDIT_DEADLINE_MARCH_5_2027_UNIX".into(), "BEDROCK_ACTIVATE_ELIGIBLE_MODELS".into(), "sanitize_for_external_llm".into(), "AgentEconomicsReport".into(), "ServerFinOpsReport".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/agent-core/src/inference.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:agent-core".into(), owner: "pallet:agents".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
        PageRecord {
            name: "pages/p10-float-loop-and-fn-size".into(),
            domain: "eng-ais".into(),
            title: "NASA P10 Float-Loop Guard, Unwrap-Free & Reqwest URL Scrubbing".into(),
            description: "Ban float while-loops, bare unwrap(), and unstripped reqwest URL errors".into(),
            content: "POT-FLOAT-LOOP-001 forbids float comparisons in while-loop conditions (use integer bounds). RUST-UNWRAP-001 forbids bare unwrap()/expect() in production crates. REQWEST-ERR-NO-URL-LEAK-001 requires e.without_url() on HTTP client errors. FreshprotocolDao blocks public agreement slugs, research simulation seeding, and cross-brand corroboration; consumer freemail skips Apollo without org.".into(),
            state: PageState::Published,
            page_type: PageType::Property,
            synonyms: vec!["POT-FLOAT-LOOP-001".into(), "without_url".into(), "FreshprotocolDao".into(), "consumer_freemail".into(), "is_ascii_hexdigit".into(), "blogDraft".into()],
            linked_assets: vec![AssetLink { asset_type: "url".into(), asset_id: "file://crates/ais-core/src/ast_queries.rs".into(), category: "DATA_MAPPING".into() }],
            rice_meta: RiceAssetMetadata { domain_tier: "tier_0_critical".into(), deprecated: false, blast_radius_id: "crate:ais-core".into(), owner: "pallet:core".into() },
            epistemic_tier: "GOVERNED_PAGE".into(),
            updated_at_unix: now,
        },
    ]);
    out
}

#[must_use]
pub fn list_domains(root: &Path) -> Vec<DomainRecord> {
    ensure_default_ontology_seeded(root);
    let raw = fs::read_to_string(ontology_dir(root).join("domains.json")).unwrap_or_default();
    serde_json::from_str(&raw).unwrap_or_default()
}

#[must_use]
pub fn list_pages(root: &Path) -> Vec<PageRecord> {
    ensure_default_ontology_seeded(root);
    load_jsonl(&ontology_dir(root).join("pages.jsonl"))
}

#[must_use]
pub fn list_snippets(root: &Path) -> Vec<SnippetRecord> {
    let now = unix_now();
    load_jsonl::<SnippetRecord>(&ontology_dir(root).join("snippets.jsonl"))
        .into_iter()
        .filter(|s| s.ttl_seconds == 0 || s.created_at_unix.saturating_add(s.ttl_seconds) >= now)
        .collect()
}

pub fn create_draft_page(
    root: &Path,
    domain: &str,
    title: &str,
    description: &str,
    content: &str,
    synonyms: Vec<String>,
    linked_assets: Vec<AssetLink>,
) -> Result<PageRecord, String> {
    ensure_default_ontology_seeded(root);
    let clean_dom = slugify(domain);
    let mut pages = list_pages(root);
    let base_id = slugify(title);
    let name = format!("pages/{base_id}");
    if let Some(existing) = pages
        .iter()
        .find(|p| p.name == name && p.domain == clean_dom)
    {
        return Ok(existing.clone());
    }
    let page = PageRecord {
        name,
        domain: clean_dom,
        title: title.trim().chars().take(200).collect(),
        description: description.trim().chars().take(1024).collect(),
        content: content.trim().chars().take(4096).collect(),
        state: PageState::Draft,
        page_type: PageType::Default,
        synonyms: synonyms.into_iter().take(20).collect(),
        linked_assets: linked_assets.into_iter().take(20).collect(),
        rice_meta: RiceAssetMetadata::default(),
        epistemic_tier: "GOVERNED_PAGE".into(),
        updated_at_unix: unix_now(),
    };
    pages.push(page.clone());
    write_jsonl_atomic(&ontology_dir(root).join("pages.jsonl"), &pages)?;
    Ok(page)
}

pub fn promote_page_published(root: &Path, page_name: &str) -> Result<PageRecord, String> {
    let mut pages = list_pages(root);
    let target = if page_name.starts_with("pages/") {
        page_name.to_string()
    } else {
        format!("pages/{page_name}")
    };
    let Some(p) = pages.iter_mut().find(|p| p.name == target) else {
        return Err(format!("ontology page not found: {target}"));
    };
    p.state = PageState::Published;
    p.updated_at_unix = unix_now();
    let cloned = p.clone();
    write_jsonl_atomic(&ontology_dir(root).join("pages.jsonl"), &pages)?;
    Ok(cloned)
}

pub fn sync_snippets_atomic(
    root: &Path,
    source_id: &str,
    incoming: Vec<SnippetRecord>,
    force: bool,
) -> Result<(usize, usize, usize), String> {
    ensure_default_ontology_seeded(root);
    let mut all = load_jsonl::<SnippetRecord>(&ontology_dir(root).join("snippets.jsonl"));
    let prev_for_src: Vec<SnippetRecord> = all
        .iter()
        .filter(|s| s.source_id == source_id)
        .cloned()
        .collect();
    let prev_count = prev_for_src.len();
    let new_ids: HashSet<String> = incoming.iter().map(|s| s.id.clone()).collect();
    let dropped = prev_for_src
        .iter()
        .filter(|s| !new_ids.contains(&s.id))
        .count();
    if !force && prev_count >= 4 && (dropped as f64) / (prev_count as f64) > FAIL_SAFE_DROP_SHARE {
        return Err(format!(
            "FAIL_SAFE_SHARE: sync would drop {dropped}/{prev_count} snippets (>50%) for {source_id}"
        ));
    }
    let prev_map: HashMap<String, String> = prev_for_src
        .into_iter()
        .map(|s| (s.id, s.body_markdown))
        .collect();
    let (mut created, mut replaced, mut unchanged) = (0usize, 0usize, 0usize);
    for s in &incoming {
        match prev_map.get(&s.id) {
            None => created += 1,
            Some(old) if old == &s.body_markdown => unchanged += 1,
            Some(_) => replaced += 1,
        }
    }
    all.retain(|s| s.source_id != source_id);
    all.extend(incoming);
    write_jsonl_atomic(&ontology_dir(root).join("snippets.jsonl"), &all)?;
    Ok((created, replaced, unchanged))
}

fn whole_token_set(s: &str) -> HashSet<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|t| t.len() >= 2)
        .map(str::to_string)
        .collect()
}

fn tokenize_terms(s: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for tok in s
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|t| t.len() >= 2)
    {
        seen.insert(tok.to_string());
    }
    seen.into_iter().collect()
}

#[must_use]
pub fn extract_query_centered_summary(content: &str, terms: &[String], max_chars: usize) -> String {
    let chars: Vec<char> = content.chars().collect();
    if chars.len() <= max_chars || max_chars == 0 {
        return content.to_string();
    }
    let lower: String = content.to_ascii_lowercase();
    let mut best_char_idx = 0usize;
    let mut best_hits = 0usize;
    // Find byte offsets where query terms match and evaluate density across a max_chars window.
    let mut match_char_positions: Vec<usize> = Vec::new();
    for term in terms {
        if term.is_empty() {
            continue;
        }
        let mut start_b = 0usize;
        while let Some(pos) = lower[start_b..].find(term.as_str()) {
            let abs_b = start_b + pos;
            let char_pos = content[..abs_b].chars().count();
            match_char_positions.push(char_pos);
            start_b = abs_b + term.len();
        }
    }
    match_char_positions.sort_unstable();
    let half = max_chars / 2;
    for &pos in &match_char_positions {
        let win_start = pos.saturating_sub(half).min(chars.len() - max_chars);
        let win_end = win_start + max_chars;
        let cnt = match_char_positions
            .iter()
            .filter(|&&p| p >= win_start && p < win_end)
            .count();
        if cnt > best_hits {
            best_hits = cnt;
            best_char_idx = win_start;
        }
    }
    let win_end = (best_char_idx + max_chars).min(chars.len());
    let slice: String = chars[best_char_idx..win_end].iter().collect();
    let mut out = String::new();
    if best_char_idx > 0 {
        out.push_str("...");
    }
    out.push_str(&slice);
    if win_end < chars.len() {
        out.push_str("...");
    }
    out
}

#[must_use]
pub fn search_ontology(
    root: &Path,
    query: &str,
    max_results: usize,
    domain_filter: Option<&str>,
) -> Vec<OntologySearchHit> {
    let q_low = query.trim().to_ascii_lowercase();
    let terms = tokenize_terms(query);
    if terms.is_empty() && q_low.is_empty() {
        return Vec::new();
    }
    let cap = max_results.clamp(1, MAX_ONTOLOGY_SEARCH_RESULTS);
    let mut hits: Vec<OntologySearchHit> = Vec::new();
    for p in list_pages(root) {
        if domain_filter.is_some_and(|df| p.domain != df) {
            continue;
        }
        let title_str = format!("{} {}", p.title, p.synonyms.join(" ")).to_ascii_lowercase();
        let title_toks = whole_token_set(&title_str);
        let desc_toks = whole_token_set(&p.description);
        let body_toks = whole_token_set(&p.content);
        let exact_asset =
            p.linked_assets.iter().any(|a| {
                !a.asset_id.is_empty() && q_low.contains(&a.asset_id.to_ascii_lowercase())
            }) || title_str == q_low;
        let (mut t_cnt, mut d_cnt, mut b_cnt) = (0usize, 0usize, 0usize);
        for t in &terms {
            if title_toks.contains(t) || title_str.contains(t) && t.len() >= 6 {
                t_cnt += 1;
            } else if desc_toks.contains(t) {
                d_cnt += 1;
            } else if body_toks.contains(t) {
                b_cnt += 1;
            }
        }
        if t_cnt + d_cnt + b_cnt == 0 && !exact_asset {
            continue;
        }
        let base = 1000.0 * f64::from(u8::from(exact_asset))
            + 100.0 * (t_cnt as f64)
            + 10.0 * (d_cnt as f64)
            + (b_cnt as f64);
        let mult = if p.state == PageState::Published {
            1.25
        } else {
            0.75
        };
        let final_score = base * mult;
        if final_score < MIN_ONTOLOGY_HIT_SCORE {
            continue;
        }
        let summary =
            extract_query_centered_summary(&p.content, &terms, MAX_ONTOLOGY_SUMMARY_CHARS);
        hits.push(OntologySearchHit {
            id: p.name,
            kind: "page".into(),
            domain: p.domain,
            state: format!("{:?}", p.state).to_ascii_uppercase(),
            epistemic_tier: p.epistemic_tier,
            title: p.title,
            summary,
            score: final_score,
            linked_assets: p.linked_assets,
        });
    }
    for s in list_snippets(root) {
        if domain_filter.is_some_and(|df| s.domain != df) {
            continue;
        }
        let title_str = format!("{} {}", s.title, s.synonyms.join(" ")).to_ascii_lowercase();
        let title_toks = whole_token_set(&title_str);
        let body_toks = whole_token_set(&s.body_markdown);
        let exact_asset = s
            .linked_assets
            .iter()
            .any(|a| !a.asset_id.is_empty() && q_low.contains(&a.asset_id.to_ascii_lowercase()));
        let (mut t_cnt, mut b_cnt) = (0usize, 0usize);
        for t in &terms {
            if title_toks.contains(t) {
                t_cnt += 1;
            } else if body_toks.contains(t) {
                b_cnt += 1;
            }
        }
        if t_cnt + b_cnt == 0 && !exact_asset {
            continue;
        }
        let score =
            1000.0 * f64::from(u8::from(exact_asset)) + 100.0 * (t_cnt as f64) + (b_cnt as f64);
        if score < MIN_ONTOLOGY_HIT_SCORE {
            continue;
        }
        let summary =
            extract_query_centered_summary(&s.body_markdown, &terms, MAX_ONTOLOGY_SUMMARY_CHARS);
        hits.push(OntologySearchHit {
            id: s.id,
            kind: "snippet".into(),
            domain: s.domain,
            state: "SYNCED".into(),
            epistemic_tier: s.epistemic_tier,
            title: s.title,
            summary,
            score,
            linked_assets: s.linked_assets,
        });
    }
    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    hits.truncate(cap);
    hits
}

pub fn get_asset_info(root: &Path, asset_type: &str, asset_id: &str) -> Value {
    let target = asset_id.trim();
    if asset_type == "knowledge_page" {
        let norm = if target.starts_with("pages/") {
            target.to_string()
        } else {
            format!("pages/{target}")
        };
        if let Some(p) = list_pages(root)
            .into_iter()
            .find(|p| p.name == norm || p.title.eq_ignore_ascii_case(target))
        {
            return json!({ "found": true, "asset_type": "knowledge_page", "page": p });
        }
        return json!({ "found": false, "asset_type": asset_type, "asset_id": target });
    }
    let linked_pages: Vec<PageRecord> = list_pages(root)
        .into_iter()
        .filter(|p| {
            p.linked_assets
                .iter()
                .any(|a| a.asset_id == target || a.asset_id.ends_with(target))
        })
        .take(5)
        .collect();
    json!({
        "found": !linked_pages.is_empty(),
        "asset_type": asset_type,
        "asset_id": target,
        "linked_pages": linked_pages,
    })
}

pub fn submit_feedback(root: &Path, rec: &FeedbackRecord) -> Result<(), String> {
    ensure_default_ontology_seeded(root);
    let path = ontology_dir(root).join("feedback.jsonl");
    let line = serde_json::to_string(rec).map_err(|e| format!("serialize feedback: {e}"))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open feedback.jsonl: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("write feedback.jsonl: {e}"))
}

#[must_use]
pub fn load_published_rice_metadata_index(root: &Path) -> BTreeMap<String, RiceAssetMetadata> {
    let mut map = BTreeMap::new();
    for p in list_pages(root) {
        if p.state != PageState::Published {
            continue;
        }
        for a in &p.linked_assets {
            let key = a
                .asset_id
                .trim_start_matches("file://")
                .trim_start_matches("./")
                .to_string();
            if !key.is_empty() {
                map.insert(key, p.rice_meta.clone());
            }
        }
    }
    map
}

#[must_use]
pub fn export_turtle(root: &Path) -> String {
    let mut out = String::from(
        "@prefix uc: <https://unitycatalog.io/ontology#> .\n\
         @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\n",
    );
    for d in list_domains(root) {
        let safe_id = d.id.replace('"', "'");
        let safe_sub = d.subtitle.replace('"', "'");
        out.push_str(&format!(
            "<uc:domain/{safe_id}> a uc:Domain ; rdfs:label \"{safe_id}\" ; uc:subtitle \"{safe_sub}\" .\n"
        ));
    }
    out.push('\n');
    for p in list_pages(root)
        .into_iter()
        .filter(|p| p.state == PageState::Published)
    {
        let safe_title = p.title.replace('"', "'");
        let safe_desc = p.description.replace('"', "'");
        out.push_str(&format!(
            "<uc:{}> a uc:Page ; uc:domain <uc:domain/{}> ; rdfs:label \"{safe_title}\" ; rdfs:comment \"{safe_desc}\" .\n",
            p.name, p.domain
        ));
    }
    out
}

#[must_use]
pub fn handle_ontology_mcp_jsonrpc(root: &Path, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "ais-unity-ontology", "version": "1.0.0" }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "ontology_search",
                        "description": "Search governed Ontology Pages & Snippets (<=3 results).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "search_query": { "type": "string" },
                                "max_results": { "type": "integer", "minimum": 1, "maximum": 3, "default": 3 }
                            },
                            "required": ["search_query"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "ontology_get_asset_info",
                        "description": "Inspect a governed Ontology Page or asset by ID.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "asset_type": { "type": "string", "enum": ["catalog", "schema", "table", "knowledge_page"] },
                                "asset_id": { "type": "string" }
                            },
                            "required": ["asset_type", "asset_id"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "ontology_list_domains",
                        "description": "List governed Unity Ontology domains.",
                        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
                    },
                    {
                        "name": "ontology_create_page",
                        "description": "Create a DRAFT Ontology Page for curator review.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "title": { "type": "string" },
                                "content": { "type": "string" },
                                "domain": { "type": "string" },
                                "description": { "type": "string" },
                                "synonyms": { "type": "array", "items": { "type": "string" } },
                                "linked_assets": { "type": "array" }
                            },
                            "required": ["title", "content", "domain"],
                            "additionalProperties": false
                        }
                    },
                    {
                        "name": "ontology_submit_feedback",
                        "description": "Record positive/negative usefulness feedback on citations.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "user_question": { "type": "string" },
                                "search_query": { "type": "string" },
                                "feedback": { "type": "array" }
                            },
                            "required": ["feedback"],
                            "additionalProperties": false
                        }
                    }
                ]
            }
        }),
        "tools/call" => dispatch_ontology_tool_call(root, &id, req),
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Unsupported method: {other}") }
        }),
    }
}

fn dispatch_ontology_tool_call(root: &Path, id: &Value, req: &Value) -> Value {
    let name = req["params"]["name"].as_str().unwrap_or("");
    let args = &req["params"]["arguments"];
    let out = match name {
        "ontology_search" => {
            let q = args["search_query"].as_str().unwrap_or("");
            let mr = args["max_results"].as_u64().unwrap_or(3) as usize;
            let hits = search_ontology(root, q, mr, None);
            json!({ "results": hits, "count": hits.len() })
        }
        "ontology_get_asset_info" => get_asset_info(
            root,
            args["asset_type"].as_str().unwrap_or("knowledge_page"),
            args["asset_id"].as_str().unwrap_or(""),
        ),
        "ontology_list_domains" => json!({ "domains": list_domains(root) }),
        "ontology_create_page" => {
            let syns: Vec<String> = args["synonyms"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let links: Vec<AssetLink> =
                serde_json::from_value(args["linked_assets"].clone()).unwrap_or_default();
            match create_draft_page(
                root,
                args["domain"].as_str().unwrap_or("eng-ais"),
                args["title"].as_str().unwrap_or(""),
                args["description"].as_str().unwrap_or(""),
                args["content"].as_str().unwrap_or(""),
                syns,
                links,
            ) {
                Ok(p) => json!({ "created": true, "page": p }),
                Err(e) => {
                    return json!({ "jsonrpc": "2.0", "id": id, "result": { "isError": true, "content": [{ "type": "text", "text": e }] } })
                }
            }
        }
        "ontology_submit_feedback" => {
            let fb: Vec<FeedbackEntry> =
                serde_json::from_value(args["feedback"].clone()).unwrap_or_default();
            let _ = submit_feedback(
                root,
                &FeedbackRecord {
                    user_question: args["user_question"].as_str().unwrap_or("").to_string(),
                    search_query: args["search_query"].as_str().unwrap_or("").to_string(),
                    feedback: fb,
                    created_at_unix: unix_now(),
                },
            );
            json!({ "recorded": true })
        }
        other => {
            return json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("Unknown ontology tool: {other}") } })
        }
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": serde_json::to_string(&out).unwrap_or_default() }], "isError": false }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ontology_draft_never_inflates_rice_and_failsafe_blocks_mass_drop() {
        let dir = std::env::temp_dir().join(format!("ais_onto_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let draft = create_draft_page(
            &dir,
            "eng-product",
            "Draft Policy",
            "unreviewed",
            "draft body",
            vec![],
            vec![AssetLink {
                asset_type: "url".into(),
                asset_id: "file://apps/product/x.rs".into(),
                category: "DATA_MAPPING".into(),
            }],
        )
        .unwrap();
        assert_eq!(draft.state, PageState::Draft);
        assert!(!load_published_rice_metadata_index(&dir).contains_key("apps/product/x.rs"));
        let promoted = promote_page_published(&dir, &draft.name).unwrap();
        assert_eq!(promoted.state, PageState::Published);
        assert!(load_published_rice_metadata_index(&dir).contains_key("apps/product/x.rs"));
        let snips: Vec<SnippetRecord> = (0..4)
            .map(|i| SnippetRecord {
                id: format!("s-{i}"),
                source_id: "sources/posthog".into(),
                domain: "telemetry-ops".into(),
                title: format!("Signal {i}"),
                body_markdown: format!("Body {i}"),
                synonyms: vec![],
                linked_assets: vec![],
                epistemic_tier: "LEARNED_SNIPPET".into(),
                ttl_seconds: 86400,
                created_at_unix: unix_now(),
            })
            .collect();
        assert_eq!(
            sync_snippets_atomic(&dir, "sources/posthog", snips.clone(), false)
                .unwrap()
                .0,
            4
        );
        assert!(sync_snippets_atomic(&dir, "sources/posthog", snips[..1].to_vec(), false).is_err());
        let hits = search_ontology(&dir, "ai_chat_completions", 3, None);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].epistemic_tier, "GOVERNED_PAGE");
        let long_body = format!(
            "{} evaluate_credit_burn_corridor caps daily spend at target_daily * 2.0.",
            "Intro padding sentence for ontology page. ".repeat(18)
        );
        let kwic = extract_query_centered_summary(
            &long_body,
            &["target_daily".to_string(), "corridor".to_string()],
            MAX_ONTOLOGY_SUMMARY_CHARS,
        );
        assert!(kwic.contains("target_daily * 2.0"), "kwic={kwic}");
        let _ = fs::remove_dir_all(&dir);
    }
}
