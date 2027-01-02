//! Automatic Construct-Level Coverage & Schema Invariant Bleeding Engine
//!
//! Provides zero-prior, AST-construct-level coverage that automatically bleeds into
//! newly added files without manual configuration or asking:
//! 1. `SchemaCatalog`: Discovers all tables, primary keys, owner columns, and status columns across any repository.
//! 2. `scan_sql_upsert_bleed`: Automatically enforces multi-tenant ownership guards (`WHERE <table>.<owner> = excluded.<owner>`).
//! 3. `ConstructCoverage`: Measures fine-grained symbol-level and hazard-level coverage (L5).

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

/// Multi-tenant table metadata discovered dynamically from schema DDL
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TableSchemaInfo {
    pub table_name: String,
    pub primary_key: String,
    pub owner_columns: Vec<String>,
    pub status_column: Option<String>,
    pub file_path: PathBuf,
    #[serde(default)]
    pub columns: Vec<String>,
    #[serde(default)]
    pub canonical_columns: Vec<String>,
}

/// Dynamic repository-wide relational schema catalog
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SchemaCatalog {
    pub tables: BTreeMap<String, TableSchemaInfo>,
}

/// Known owner column names in multi-tenant systems
pub const CANONICAL_OWNER_COLUMNS: &[&str] = &[
    "user_id",
    "tenant_id",
    "provider_id",
    "consumer_id",
    "author_id",
    "payer_id",
    "payee_id",
    "creator_id",
    "owner_id",
    "claimant_id",
    "subject_id",
    "participant_id",
    "entity",
    "legal_entity",
    "voter_id",
    "delegator_id",
    "rater_id",
    "triggered_by",
    "user_did",
    "subject_did",
    "azure_id",
    "actor_id",
    "partner_id",
    "requester_id",
    "owner_did",
    "caller_did",
];

impl SchemaCatalog {
    /// Discover all table schemas and multi-tenant owner columns across the repository
    pub fn discover(root: &Path) -> Self {
        use rayon::prelude::*;

        let mut tables = BTreeMap::new();
        let inv = crate::structure::WorkspaceInventory::discover(root);
        let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
        let canonical = inv.collect_canonical_files(root);
        let file_contents: Vec<(PathBuf, String)> = canonical
            .par_iter()
            .filter_map(|abs_path| {
                let rel_path = abs_path.strip_prefix(root).unwrap_or(abs_path);
                if rel_path.components().any(|c| {
                    crate::structure::is_ignored_directory_name(&c.as_os_str().to_string_lossy())
                }) || crate::pallets::is_manifest_excluded(
                    root,
                    abs_path,
                    manifest_excludes.as_ref(),
                ) {
                    return None;
                }
                let path_low = rel_path.to_string_lossy().to_lowercase();
                if path_low.contains("scanner_canaries") {
                    return None;
                }
                let ext = abs_path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext != "sql" && is_bleed_skipped_path(rel_path, &["rs", "ts", "js", "py"], &[]) {
                    return None;
                }
                if !matches!(ext, "sql" | "rs" | "ts" | "js" | "py") {
                    return None;
                }
                let raw_content = std::fs::read_to_string(abs_path).ok()?;
                let content = if ext == "rs" {
                    crate::ast::strip_cfg_test_blocks(&raw_content)
                } else {
                    raw_content
                };
                Some((abs_path.clone(), content))
            })
            .collect();
        for (abs_path, content) in &file_contents {
            Self::extract_tables_from_content(abs_path, content, &mut tables);
        }
        for (_abs_path, content) in &file_contents {
            Self::extract_ensure_table_calls(content, &mut tables);
            Self::extract_ensure_columns_calls(content, &mut tables);
            Self::extract_alter_table_columns(content, &mut tables);
        }

        Self { tables }
    }

    /// Extract CREATE TABLE statements and column definitions from content
    fn extract_tables_from_content(
        file_path: &Path,
        content: &str,
        tables: &mut BTreeMap<String, TableSchemaInfo>,
    ) {
        let upper = content.to_ascii_uppercase();
        let mut search_idx = 0;

        while let Some(pos) = upper[search_idx..].find("CREATE TABLE") {
            let mut actual_pos = search_idx + pos;
            while actual_pos < content.len() && !content.is_char_boundary(actual_pos) {
                actual_pos += 1;
            }
            let mut end_pos = (actual_pos + 2500).min(content.len());
            while end_pos > actual_pos && !content.is_char_boundary(end_pos) {
                end_pos -= 1;
            }
            let snippet = &content[actual_pos..end_pos];

            if let Some((table_name, pk, owners, status)) =
                Self::parse_create_table_snippet(snippet)
            {
                if !table_name.is_empty() && !pk.is_empty() {
                    let cols = Self::parse_create_table_columns(snippet);
                    let rel_path = file_path.to_path_buf();
                    let is_sql_file = rel_path.extension().and_then(|e| e.to_str()) == Some("sql");
                    let entry =
                        tables
                            .entry(table_name.clone())
                            .or_insert_with(|| TableSchemaInfo {
                                table_name,
                                primary_key: pk,
                                owner_columns: owners,
                                status_column: status,
                                file_path: rel_path.clone(),
                                columns: Vec::new(),
                                canonical_columns: Vec::new(),
                            });
                    if is_sql_file {
                        entry.file_path = rel_path;
                    }
                    for col in cols {
                        if !entry.columns.contains(&col) {
                            entry.columns.push(col.clone());
                        }
                        if is_sql_file && !entry.canonical_columns.contains(&col) {
                            entry.canonical_columns.push(col);
                        }
                    }
                }
            }

            search_idx = actual_pos + "CREATE TABLE".len();
        }
        Self::extract_ensure_table_calls(content, tables);
        Self::extract_ensure_columns_calls(content, tables);
        Self::extract_alter_table_columns(content, tables);
    }

    fn extract_ensure_columns_calls(content: &str, tables: &mut BTreeMap<String, TableSchemaInfo>) {
        static SPEC_CALL_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(
                r##"(?:ensure_columns|ensure_table)\s*\(\s*[^,]+,\s*"([a-zA-Z0-9_]+)"\s*,"##,
            )
            .unwrap_or_else(|_| unreachable!())
        });
        static COL_SPEC_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r##"ColumnSpec::new\s*\(\s*"([a-zA-Z0-9_]+)"\s*,"##)
                .unwrap_or_else(|_| unreachable!())
        });
        for cap in SPEC_CALL_RE.captures_iter(content) {
            let tbl = cap[1].to_ascii_lowercase();
            let Some(m) = cap.get(0) else { continue };
            let rest = &content[m.end()..];
            let end = rest.find(");").unwrap_or(rest.len()).min(4096);
            let window = &rest[..end];
            if let Some(info) = tables.get_mut(&tbl) {
                for sc in COL_SPEC_RE.captures_iter(window) {
                    let col = sc[1].to_ascii_lowercase();
                    if !col.is_empty() && !info.columns.contains(&col) {
                        info.columns.push(col.clone());
                    }
                    if !col.is_empty() && !info.canonical_columns.contains(&col) {
                        info.canonical_columns.push(col);
                    }
                }
            }
        }
    }

    fn extract_ensure_table_calls(content: &str, tables: &mut BTreeMap<String, TableSchemaInfo>) {
        static ENSURE_TABLE_RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(
                    r##"ensure_table\s*\(\s*[^,]+,\s*"([a-zA-Z0-9_]+)"\s*,\s*(?:r#*)?""##,
                )
                .unwrap_or_else(|_| unreachable!())
            });
        for cap in ENSURE_TABLE_RE.captures_iter(content) {
            let tbl = cap[1].to_ascii_lowercase();
            let Some(m) = cap.get(0) else { continue };
            let rest = &content[m.end()..];
            let snippet = safe_slice(rest, 0, 2500);
            let cols = Self::parse_create_table_columns(snippet);
            if let Some(info) = tables.get_mut(&tbl) {
                for col in cols {
                    if !info.columns.contains(&col) {
                        info.columns.push(col.clone());
                    }
                    if !info.canonical_columns.contains(&col) {
                        info.canonical_columns.push(col);
                    }
                }
            }
        }
    }

    fn extract_alter_table_columns(content: &str, tables: &mut BTreeMap<String, TableSchemaInfo>) {
        static ALTER_ADD_COL_RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| {
                regex::Regex::new(
                    r"(?i)ALTER\s+TABLE\s+([a-zA-Z0-9_`]+)\s+ADD\s+(?:COLUMN\s+)?([a-zA-Z0-9_`]+)",
                )
                .unwrap_or_else(|_| unreachable!())
            });
        for cap in ALTER_ADD_COL_RE.captures_iter(content) {
            let tbl = cap[1].trim_matches('`').to_ascii_lowercase();
            let col = cap[2].trim_matches('`').to_ascii_lowercase();
            if let Some(info) = tables.get_mut(&tbl) {
                if !col.is_empty() && !info.columns.contains(&col) {
                    info.columns.push(col.clone());
                }
                if !col.is_empty() && !info.canonical_columns.contains(&col) {
                    info.canonical_columns.push(col);
                }
            }
        }
    }

    pub fn parse_create_table_columns(snippet: &str) -> Vec<String> {
        let Some(open_paren) = snippet.find('(') else {
            return Vec::new();
        };
        let mut depth = 0i32;
        let mut body_end = snippet.len();
        for (i, c) in snippet[open_paren..].char_indices() {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    body_end = open_paren + i;
                    break;
                }
            }
        }
        let raw_body = &snippet[open_paren + 1..body_end];
        let body: String = raw_body
            .lines()
            .map(|l| l.split("--").next().unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        let mut cols = Vec::new();
        // Walk top-level comma-separated items inside CREATE TABLE (...)
        let mut item_start = 0usize;
        let mut p_depth = 0i32;
        for (idx, ch) in body.char_indices() {
            match ch {
                '(' => p_depth += 1,
                ')' => p_depth -= 1,
                ',' if p_depth == 0 => {
                    Self::push_col_from_def(&body[item_start..idx], &mut cols);
                    item_start = idx + 1;
                }
                _ => {}
            }
        }
        Self::push_col_from_def(&body[item_start..], &mut cols);
        cols
    }

    fn push_col_from_def(def: &str, cols: &mut Vec<String>) {
        let trimmed = def
            .lines()
            .filter(|l| !l.trim_start().starts_with("--"))
            .collect::<Vec<_>>()
            .join(" ");
        let first = trimmed
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '[' | ']'))
            .to_ascii_lowercase();
        if first.is_empty()
            || matches!(
                first.as_str(),
                "primary" | "foreign" | "unique" | "check" | "constraint" | "index"
            )
            || !first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return;
        }
        if !cols.contains(&first) {
            cols.push(first);
        }
    }

    /// Parse a single CREATE TABLE snippet
    pub fn parse_create_table_snippet(
        snippet: &str,
    ) -> Option<(String, String, Vec<String>, Option<String>)> {
        let open_paren = snippet.find('(')?;
        let header = snippet[..open_paren].trim();
        let header_words: Vec<&str> = header.split_whitespace().collect();
        let table_name_raw = header_words
            .last()?
            .trim_matches(|c: char| c == '`' || c == '"' || c == '\'' || c == '[' || c == ']');
        let table_name = table_name_raw.to_lowercase();
        if table_name == "if" || table_name == "not" || table_name == "exists" {
            return None;
        }

        let mut depth = 0;
        let mut body_end = snippet.len();
        for (i, c) in snippet[open_paren..].char_indices() {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    body_end = open_paren + i;
                    break;
                }
            }
        }
        let body = &snippet[open_paren + 1..body_end];

        let mut pk = "id".to_string();
        let mut owners = Vec::new();
        let mut status = None;

        for line in body.split([',', '\n']) {
            let trimmed = line.trim();
            let upper_line = trimmed.to_uppercase();
            let col_name_raw = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == '`' || c == '"' || c == '\'' || c == '[' || c == ']');
            let col_name = col_name_raw.to_lowercase();

            if upper_line.contains("PRIMARY KEY") && !col_name.is_empty() && col_name != "primary" {
                pk = col_name.clone();
            }

            for &canonical_owner in CANONICAL_OWNER_COLUMNS {
                if col_name == canonical_owner && !owners.contains(&canonical_owner.to_string()) {
                    owners.push(canonical_owner.to_string());
                }
            }

            if (col_name == "status" || col_name == "approval_status" || col_name == "claim_status")
                && status.is_none()
            {
                status = Some(col_name);
            }
        }

        Some((table_name, pk, owners, status))
    }

    /// Check if a table has a known owner column
    pub fn get_table_owner_column(&self, table: &str) -> Option<&str> {
        let lower = table.to_lowercase();
        self.tables
            .get(&lower)
            .and_then(|info| info.owner_columns.first().map(|s| s.as_str()))
    }

    /// Check if a table has a known primary key
    pub fn get_table_primary_key(&self, table: &str) -> &str {
        let lower = table.to_lowercase();
        self.tables
            .get(&lower)
            .map_or("id", |info| info.primary_key.as_str())
    }
}

/// Slices string s safely at UTF-8 char boundaries
pub fn safe_slice(s: &str, start: usize, len: usize) -> &str {
    let mut actual_start = start.min(s.len());
    while actual_start > 0 && !s.is_char_boundary(actual_start) {
        actual_start -= 1;
    }
    let mut actual_end = (actual_start + len).min(s.len());
    while !s.is_char_boundary(actual_end) {
        actual_end -= 1;
    }
    &s[actual_start..actual_end]
}

/// A detected construct-level coverage violation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstructCoverageFinding {
    pub rule_code: String,
    pub file_path: PathBuf,
    pub line_number: usize,
    pub table_name: String,
    pub construct_type: String,
    pub description: String,
}

fn is_bleed_skipped_path(rel_path: &Path, exts: &[&str], extra_ignores: &[&str]) -> bool {
    let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if !exts.contains(&ext) {
        return true;
    }
    let path_low = rel_path.to_string_lossy().to_lowercase();
    crate::provenance::is_test_or_mock_path(rel_path)
        || path_low.contains("scanner_canaries")
        || path_low.starts_with("xtask")
        || path_low.starts_with("crates/ais-core/")
        || path_low.starts_with("crates/ais-cli/")
        || extra_ignores.iter().any(|ig| path_low.contains(ig))
}

fn read_prod_content(root: &Path, rel_path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(root.join(rel_path)).ok()?;
    let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext == "rs" {
        Some(crate::ast::strip_cfg_test_blocks(&content))
    } else {
        Some(content)
    }
}

fn line_has_slash_in_string(trimmed: &str) -> bool {
    let mut in_quote = false;
    let chars: Vec<char> = trimmed.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '"' && (i == 0 || chars[i - 1] != '\\') {
            in_quote = !in_quote;
        }
        if in_quote
            && i + 2 < chars.len()
            && chars[i] == ' '
            && chars[i + 1] == '/'
            && chars[i + 2] == ' '
        {
            return true;
        }
    }
    false
}

fn is_const_or_safe_denominator(rhs: &str, base_denom: &str) -> bool {
    const PRIMITIVE_TYPES: &[&str] = &[
        "Decimal", "f64", "f32", "u64", "i64", "u128", "i128", "u32", "i32", "usize", "isize",
    ];
    let is_const = rhs.contains("::")
        || (!base_denom.is_empty()
            && base_denom
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '_'))
        || PRIMITIVE_TYPES.contains(&base_denom);
    let is_fn_call = rhs.trim().starts_with(&format!("{base_denom}("));
    let is_safe_name = base_denom.starts_with("safe_")
        || base_denom.ends_with("_safe")
        || base_denom.contains("safe");
    let is_inline_floor = rhs.contains(".max(1")
        || rhs.contains(".max(0.0") && !rhs.contains(".max(0.0)") && !rhs.contains(".max(0.0_");
    base_denom.is_empty()
        || is_const
        || is_fn_call
        || is_safe_name
        || is_inline_floor
        || !base_denom.chars().next().unwrap_or('0').is_alphabetic()
        || base_denom == "self"
        || base_denom == "std"
}

fn context_has_zero_guard(context: &str, denom_expr: &str, base_denom: &str) -> bool {
    const ZERO_CHECKS: &[&str] = &[
        " > 0", " != 0", " == 0", " <= 0", " < 0", " == 0.0", " <= 0.0", " < 0.0", " > 0.0",
        " != 0.0", ".max(", ".clamp(", " >= 1",
    ];
    const GLOBAL_GUARDS: &[&str] = &[
        "amount_cents > 0",
        "is_empty()",
        "total == 0",
        "len == 0",
        "n == 0",
        "s.is_empty()",
        "safe_days",
        "safe_period_days",
        "safe_limit",
        "EPSILON",
        "NUM-SAFE",
    ];
    let has_var_guard = ZERO_CHECKS.iter().any(|op| {
        context.contains(&format!("{base_denom}{op}"))
            || context.contains(&format!("{denom_expr}{op}"))
    });
    let has_let_clamp = context.contains(&format!("let {base_denom} ="))
        && [".max(", ".clamp(", "+ 1", "2.0", "u8"]
            .iter()
            .any(|g| context.contains(g));
    let has_field_guard = context.contains(&format!("{base_denom}."))
        && (context.contains("> 0") || context.contains("== 0"));
    has_var_guard
        || has_let_clamp
        || has_field_guard
        || context.contains(&format!("{base_denom}.len()"))
        || GLOBAL_GUARDS.iter().any(|g| context.contains(g))
}

/// Bleeding scanner: scans any repository for unguarded multi-tenant SQL mutations without hardcoded lists
pub fn scan_sql_upsert_bleed(
    root: &Path,
    catalog: &SchemaCatalog,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    use rayon::prelude::*;

    let tracked = crate::discovery::collect_git_tracked_files(root);
    let per_file: Vec<(usize, Vec<ConstructCoverageFinding>)> = tracked
        .par_iter()
        .filter_map(|rel_path| scan_sql_upsert_bleed_file(root, rel_path, catalog))
        .collect();
    let mut findings = Vec::new();
    let mut total_scanned: usize = 0;
    for (s, f) in per_file {
        total_scanned += s;
        findings.extend(f);
    }
    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

fn scan_sql_upsert_bleed_file(
    root: &Path,
    rel_path: &Path,
    catalog: &SchemaCatalog,
) -> Option<(usize, Vec<ConstructCoverageFinding>)> {
    let mut findings = Vec::new();
    let mut total_scanned: usize = 0;
    {
        let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "sql") {
            return None;
        }

        if is_bleed_skipped_path(rel_path, &["rs", "sql"], &[]) {
            return None;
        }

        let content = read_prod_content(root, rel_path)?;

        let upper = content.to_ascii_uppercase();
        let mut search_idx = 0;

        while let Some(pos) = upper[search_idx..].find("INSERT") {
            let actual_pos = search_idx + pos;
            let after_insert = &upper[actual_pos..];
            let match_len = if after_insert.starts_with("INSERT INTO") {
                Some("INSERT INTO".len())
            } else if after_insert.starts_with("INSERT OR REPLACE INTO") {
                Some("INSERT OR REPLACE INTO".len())
            } else if after_insert.starts_with("INSERT OR IGNORE INTO") {
                Some("INSERT OR IGNORE INTO".len())
            } else {
                None
            };

            let Some(kw_len) = match_len else {
                search_idx = actual_pos + "INSERT".len();
                continue;
            };

            let raw_snippet = safe_slice(&content, actual_pos, 3000);
            let stmt_end = if ext == "sql" {
                raw_snippet.find(';').unwrap_or(raw_snippet.len())
            } else if let Some(conf_pos) = raw_snippet.find("ON CONFLICT") {
                let next_insert = raw_snippet[kw_len..]
                    .to_uppercase()
                    .find("INSERT")
                    .map(|p| p + kw_len);
                if next_insert.is_none_or(|ni| conf_pos < ni) {
                    let after_conf = &raw_snippet[conf_pos..];
                    after_conf
                        .find(';')
                        .map(|p| conf_pos + p + 1)
                        .unwrap_or(raw_snippet.len())
                        .min(raw_snippet.len())
                } else {
                    raw_snippet.find(';').unwrap_or(raw_snippet.len())
                }
            } else {
                raw_snippet.find(';').unwrap_or(raw_snippet.len())
            };
            let snippet = &raw_snippet[..stmt_end];
            let snippet_upper = safe_slice(&upper, actual_pos, stmt_end);

            if snippet_upper.starts_with("INSERT OR REPLACE INTO")
                && !snippet_upper.contains("ON CONFLICT")
            {
                if let Some((table_name, pk, detected_owners)) =
                    resolve_upsert_target(snippet, catalog)
                {
                    let pk_is_owner = detected_owners.iter().any(|o| o == &pk);
                    let strict_tbl = is_strict_delete_owner_table(&table_name);
                    if strict_tbl && !pk_is_owner {
                        total_scanned += 1;
                        let prefix_start = actual_pos.saturating_sub(200);
                        let snippet_with_prefix = safe_slice(
                            &content,
                            prefix_start,
                            (actual_pos - prefix_start) + stmt_end,
                        );
                        let is_exempt = snippet_with_prefix.contains("SQL-UPSERT-TENANT-EXEMPT")
                            || snippet_with_prefix.contains("compliance:ignore")
                            || snippet_with_prefix.contains("local-first:vault-writer");
                        if !is_exempt {
                            let line_no = content[..actual_pos].lines().count();
                            let first_owner = &detected_owners[0];
                            findings.push(ConstructCoverageFinding {
                                rule_code: "SQL-UPSERT-TENANT-AUTO".to_string(),
                                file_path: rel_path.to_path_buf(),
                                line_number: line_no,
                                table_name: table_name.clone(),
                                construct_type: "INSERT OR REPLACE".to_string(),
                                description: format!(
                                    "Strict multi-tenant table '{table_name}' with non-owner PK '{pk}' uses 'INSERT OR REPLACE INTO' without owner guard (use ON CONFLICT DO UPDATE ... WHERE {table_name}.{first_owner} = excluded.{first_owner})"
                                ),
                            });
                        }
                    }
                }
            }

            if snippet_upper.contains("ON CONFLICT") && snippet_upper.contains("DO UPDATE SET") {
                if let Some((table_name, pk, detected_owners)) =
                    resolve_upsert_target(snippet, catalog)
                {
                    total_scanned += 1;
                    let mut conflict_has_owner = false;
                    if let Some(on_conf_pos) = snippet.find("ON CONFLICT") {
                        let after_conf = &snippet[on_conf_pos + "ON CONFLICT".len()..];
                        if let Some(do_update_pos) = after_conf.find("DO UPDATE SET") {
                            let between = &after_conf[..do_update_pos];
                            if let (Some(c_open), Some(c_close)) =
                                (between.find('('), between.rfind(')'))
                            {
                                let conflict_target = between[c_open + 1..c_close].to_lowercase();
                                if detected_owners
                                    .iter()
                                    .any(|o| conflict_target.split(',').any(|c| c.trim() == o))
                                {
                                    conflict_has_owner = true;
                                }
                            }
                        } else {
                            continue;
                        }
                    }

                    if !conflict_has_owner {
                        let prefix_start = actual_pos.saturating_sub(200);
                        let snippet_with_prefix = safe_slice(
                            &content,
                            prefix_start,
                            (actual_pos - prefix_start) + stmt_end,
                        );
                        let is_exempt = snippet_with_prefix.contains("SQL-UPSERT-TENANT-EXEMPT")
                            || snippet_with_prefix.contains("compliance:ignore")
                            || snippet_with_prefix.contains("local-first:vault-writer");

                        let has_owner_guard = if let Some(do_update_pos) =
                            snippet.find("DO UPDATE SET")
                        {
                            let after_do_update = &snippet[do_update_pos + "DO UPDATE SET".len()..];
                            if let Some(where_pos) = after_do_update.find("WHERE ") {
                                let raw_where = &after_do_update[where_pos..];
                                let in_quote_where =
                                    raw_where.split('"').next().unwrap_or(raw_where);
                                let where_clause = if let Some(r_pos) =
                                    in_quote_where.to_uppercase().find(" RETURNING ")
                                {
                                    &in_quote_where[..r_pos]
                                } else {
                                    in_quote_where
                                };
                                detected_owners.iter().any(|o| {
                                    where_clause
                                        .contains(&format!("{table_name}.{o} = excluded.{o}"))
                                        || where_clause.contains(&format!("{table_name}.{o} = ?"))
                                        || where_clause.contains(&format!("{table_name}.{o}="))
                                        || where_clause.contains(&format!("{o} = excluded.{o}"))
                                        || where_clause.contains(&format!("{o} = ?"))
                                        || where_clause.contains(&format!("{o}="))
                                })
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if !has_owner_guard && !is_exempt {
                            let line_no = content[..actual_pos].lines().count();
                            let first_owner = &detected_owners[0];
                            findings.push(ConstructCoverageFinding {
                                rule_code: "SQL-UPSERT-TENANT-AUTO".to_string(),
                                file_path: rel_path.to_path_buf(),
                                line_number: line_no,
                                table_name: table_name.clone(),
                                construct_type: "ON CONFLICT DO UPDATE".to_string(),
                                description: format!(
                                    "Multi-tenant table '{table_name}' with owner '{first_owner}' has unguarded 'ON CONFLICT({pk}) DO UPDATE SET' lacking 'WHERE {table_name}.{first_owner} = excluded.{first_owner}'"
                                ),
                            });
                        }
                    }
                }
            }

            search_idx = actual_pos + kw_len;
        }
    }

    Some((total_scanned, findings))
}

/// Resolve the target table, primary key, and detected owner columns from an upsert snippet
fn resolve_upsert_target(
    snippet: &str,
    catalog: &SchemaCatalog,
) -> Option<(String, String, Vec<String>)> {
    let words: Vec<&str> = snippet.split_whitespace().collect();
    if words.len() < 3 {
        return None;
    }

    let mut table_name_raw = "";
    for i in 0..words.len().saturating_sub(1) {
        if words[i].eq_ignore_ascii_case("INSERT")
            && words[i + 1].eq_ignore_ascii_case("INTO")
            && i + 2 < words.len()
        {
            table_name_raw = words[i + 2];
            break;
        }
        if words[i].eq_ignore_ascii_case("INSERT")
            && words
                .get(i + 1)
                .is_some_and(|w| w.eq_ignore_ascii_case("OR"))
            && words.get(i + 2).is_some_and(|w| {
                w.eq_ignore_ascii_case("REPLACE") || w.eq_ignore_ascii_case("IGNORE")
            })
            && words
                .get(i + 3)
                .is_some_and(|w| w.eq_ignore_ascii_case("INTO"))
            && i + 4 < words.len()
        {
            table_name_raw = words[i + 4];
            break;
        }
    }

    let table_name = table_name_raw
        .trim_matches(|c: char| {
            c == '(' || c == '`' || c == '"' || c == '\'' || c == '[' || c == ']'
        })
        .to_lowercase();
    if table_name.is_empty() {
        return None;
    }

    // 1. Extract inline column list inside snippet if present
    let cols: Vec<String> = if let Some(open_paren) = snippet.find('(') {
        if let Some(close_paren) = snippet[open_paren..].find(')') {
            snippet[open_paren + 1..open_paren + close_paren]
                .split(',')
                .map(|s| {
                    s.trim()
                        .trim_matches(|c: char| {
                            c == '`' || c == '"' || c == '\'' || c == '[' || c == ']'
                        })
                        .to_lowercase()
                })
                .collect()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // 2. Check SchemaCatalog
    if let Some(info) = catalog.tables.get(&table_name) {
        let active_owners: Vec<String> = info
            .owner_columns
            .iter()
            .filter(|o| cols.is_empty() || cols.iter().any(|c| c == *o))
            .cloned()
            .collect();
        if !active_owners.is_empty() {
            return Some((table_name.clone(), info.primary_key.clone(), active_owners));
        }
    }

    // 3. Check inline column list inside snippet for canonical owner names
    let mut detected = Vec::new();
    for &canonical_owner in CANONICAL_OWNER_COLUMNS {
        if cols.iter().any(|c| canonical_owner == c) {
            detected.push(canonical_owner.to_string());
        }
    }

    if !detected.is_empty() {
        return Some((table_name, "id".to_string(), detected));
    }

    None
}

/// Scans for UPDATE statements on multi-tenant tables that lack WHERE clauses or owner guards
pub fn scan_sql_update_bleed(
    root: &Path,
    catalog: &SchemaCatalog,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let mut findings = Vec::new();
    let mut total_scanned: usize = 0;
    let tracked = crate::discovery::collect_git_tracked_files(root);

    for rel_path in &tracked {
        let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "sql") {
            continue;
        }

        if is_bleed_skipped_path(rel_path, &["rs", "sql"], &[]) {
            continue;
        }

        let Some(content) = read_prod_content(root, rel_path) else {
            continue;
        };

        let upper = content.to_ascii_uppercase();
        let mut search_idx = 0;

        let path_str_low = rel_path.to_string_lossy().to_lowercase();
        let is_migration = path_str_low.contains("migration") || path_str_low.contains(".up.sql");

        while let Some(pos) = upper[search_idx..].find("UPDATE ") {
            let actual_pos = search_idx + pos;
            let forward_len = (content.len() - actual_pos).min(1500);
            let raw_snippet = safe_slice(&content, actual_pos, forward_len);
            let stmt_end = raw_snippet.find(';').unwrap_or(raw_snippet.len());
            let snippet = &raw_snippet[..stmt_end];
            let snippet_upper = safe_slice(&upper, actual_pos, stmt_end);
            let _forward_upper = safe_slice(&upper, actual_pos, forward_len);

            if snippet_upper.contains(" SET ") {
                let words: Vec<&str> = snippet.split_whitespace().collect();
                if words.len() >= 3 && words[0].eq_ignore_ascii_case("UPDATE") {
                    let table_name = words[1]
                        .trim_matches(|c: char| {
                            c == '`' || c == '"' || c == '\'' || c == '[' || c == ']'
                        })
                        .to_lowercase();
                    if let Some(owner) = catalog.get_table_owner_column(&table_name) {
                        total_scanned += 1;
                        let prefix_start = actual_pos.saturating_sub(300);
                        let context_window = safe_slice(
                            &content,
                            prefix_start,
                            (actual_pos - prefix_start) + forward_len,
                        );
                        let is_exempt = is_migration
                            || context_window.contains("local-first:vault-writer")
                            || context_window.contains("SQL-UPDATE-TENANT-EXEMPT")
                            || context_window.contains("compliance:ignore")
                            || path_str_low.contains("scheduler/src/jobs")
                            || path_str_low.contains("ttl_cleanup");

                        let is_ttl_or_system = raw_snippet.contains("expires_at")
                            || raw_snippet.contains("expiry_timestamp <")
                            || raw_snippet.contains("key_hash")
                            || raw_snippet.contains("created_at <");

                        let (has_where, has_owner) = if let Some(w_pos) =
                            snippet_upper.find(" WHERE ")
                        {
                            let set_clause = &snippet[..w_pos];
                            let raw_where = &snippet[w_pos + " WHERE ".len()..];
                            let in_quote_where = raw_where.split('"').next().unwrap_or(raw_where);
                            let where_clause = if let Some(r_pos) =
                                in_quote_where.to_uppercase().find(" RETURNING ")
                            {
                                &in_quote_where[..r_pos]
                            } else {
                                in_quote_where
                            };
                            let set_assigns_owner = [
                                "user_id =",
                                "user_id=",
                                "tenant_id =",
                                "tenant_id=",
                                "consumer_id =",
                                "consumer_id=",
                                "provider_id =",
                                "provider_id=",
                                "author_id =",
                                "author_id=",
                                "payer_id =",
                                "payer_id=",
                                "approved_by =",
                                "approved_by=",
                            ]
                            .iter()
                            .any(|pattern| set_clause.to_lowercase().contains(pattern));

                            let where_has_owner = sql_clause_mentions_column(where_clause, owner)
                                || sql_clause_mentions_column(where_clause, "user_id")
                                || sql_clause_mentions_column(where_clause, "azure_id")
                                || sql_clause_mentions_column(where_clause, "platform_user_id")
                                || sql_clause_mentions_column(where_clause, "consumer_id")
                                || sql_clause_mentions_column(where_clause, "tenant_id")
                                || sql_clause_mentions_column(where_clause, "provider_id");

                            let pk = catalog.get_table_primary_key(&table_name);
                            let where_has_pk =
                                is_scoped_owner_or_row_key(&table_name, owner, pk, where_clause);

                            let valid_owner_guard = if set_assigns_owner {
                                where_has_owner
                            } else {
                                where_has_owner || where_has_pk || is_ttl_or_system
                            };
                            (true, valid_owner_guard)
                        } else {
                            (false, false)
                        };

                        if (!has_where || !has_owner) && !is_exempt {
                            let line_no = content[..actual_pos].lines().count();
                            findings.push(ConstructCoverageFinding {
                                rule_code: "SQL-UPDATE-TENANT-AUTO".to_string(),
                                file_path: rel_path.clone(),
                                line_number: line_no,
                                table_name: table_name.clone(),
                                construct_type: "UPDATE SET".to_string(),
                                description: format!(
                                    "Multi-tenant table '{table_name}' update lacks explicit owner '{owner}' or primary key WHERE scoping"
                                ),
                            });
                        }
                    }
                }
            }

            search_idx = actual_pos + "UPDATE ".len();
        }
    }

    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

/// Scans for DELETE FROM statements on multi-tenant tables that lack WHERE clauses
pub fn scan_sql_delete_bleed(
    root: &Path,
    catalog: &SchemaCatalog,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let mut findings = Vec::new();
    let mut total_scanned: usize = 0;
    let tracked = crate::discovery::collect_git_tracked_files(root);

    for rel_path in &tracked {
        let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "sql") {
            continue;
        }

        if is_bleed_skipped_path(rel_path, &["rs", "sql"], &[]) {
            continue;
        }

        let Some(content) = read_prod_content(root, rel_path) else {
            continue;
        };

        let upper = content.to_ascii_uppercase();
        let mut search_idx = 0;

        let path_str_low = rel_path.to_string_lossy().to_lowercase();
        let is_migration = path_str_low.contains("migration") || path_str_low.contains(".up.sql");

        while let Some(pos) = upper[search_idx..].find("DELETE FROM ") {
            let actual_pos = search_idx + pos;
            let forward_len = (content.len() - actual_pos).min(1500);
            let raw_snippet = safe_slice(&content, actual_pos, forward_len);
            let stmt_end = raw_snippet.find(';').unwrap_or(raw_snippet.len());
            let snippet = &raw_snippet[..stmt_end];
            let snippet_upper = safe_slice(&upper, actual_pos, stmt_end);
            let forward_upper = safe_slice(&upper, actual_pos, forward_len);

            let words: Vec<&str> = snippet.split_whitespace().collect();
            if words.len() >= 3
                && words[0].eq_ignore_ascii_case("DELETE")
                && words[1].eq_ignore_ascii_case("FROM")
            {
                let table_name = words[2]
                    .trim_matches(|c: char| {
                        c == '`' || c == '"' || c == '\'' || c == '[' || c == ']'
                    })
                    .to_lowercase();
                if let Some(owner) = catalog.get_table_owner_column(&table_name) {
                    total_scanned += 1;
                    let prefix_start = actual_pos.saturating_sub(300);
                    let context_window = safe_slice(
                        &content,
                        prefix_start,
                        (actual_pos - prefix_start) + forward_len,
                    );
                    let is_exempt = is_migration
                        || context_window.contains("local-first:vault-writer")
                        || context_window.contains("SQL-DELETE-TENANT-EXEMPT")
                        || context_window.contains("compliance:ignore")
                        || path_str_low.contains("scheduler/src/jobs")
                        || path_str_low.contains("ttl_cleanup");

                    let is_ttl_or_system = raw_snippet.contains("expires_at")
                        || raw_snippet.contains("expiry_timestamp <")
                        || raw_snippet.contains("created_at <")
                        || raw_snippet.contains("acted_at <")
                        || raw_snippet.contains("status = 'dead_letter'")
                        || raw_snippet.contains("phone_number =");

                    let pk = catalog.get_table_primary_key(&table_name);
                    let (has_where, has_filter) = if let Some(w_pos) = snippet_upper.find(" WHERE ")
                    {
                        let raw_where = &snippet[w_pos + " WHERE ".len()..];
                        let in_quote_where = raw_where.split('"').next().unwrap_or(raw_where);
                        let where_clause = if let Some(r_pos) =
                            in_quote_where.to_uppercase().find(" RETURNING ")
                        {
                            &in_quote_where[..r_pos]
                        } else {
                            in_quote_where
                        };
                        let ok = is_scoped_delete_where(&table_name, owner, pk, where_clause)
                            || is_ttl_or_system;
                        (true, ok)
                    } else if let Some(w_pos) = forward_upper.find(" WHERE ") {
                        let raw_where = &raw_snippet[w_pos + " WHERE ".len()..];
                        let in_quote_where = raw_where.split('"').next().unwrap_or(raw_where);
                        let where_clause = if let Some(r_pos) =
                            in_quote_where.to_uppercase().find(" RETURNING ")
                        {
                            &in_quote_where[..r_pos]
                        } else {
                            in_quote_where
                        };
                        let ok = is_scoped_delete_where(&table_name, owner, pk, where_clause)
                            || is_ttl_or_system;
                        (true, ok)
                    } else {
                        (false, false)
                    };

                    if (!has_where || !has_filter) && !is_exempt {
                        let line_no = content[..actual_pos].lines().count();
                        findings.push(ConstructCoverageFinding {
                            rule_code: "SQL-DELETE-TENANT-AUTO".to_string(),
                            file_path: rel_path.clone(),
                            line_number: line_no,
                            table_name: table_name.clone(),
                            construct_type: "DELETE FROM".to_string(),
                            description: format!(
                                "Multi-tenant table '{table_name}' delete lacks explicit owner '{owner}' or primary key WHERE scoping"
                            ),
                        });
                    }
                }
            }

            search_idx = actual_pos + "DELETE FROM ".len();
        }
    }

    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

fn select_has_owner_or_scope_guard(
    content: &str,
    actual_pos: usize,
    stmt_end: usize,
    _snippet: &str,
    snippet_upper: &str,
    _owner: &str,
) -> bool {
    let window_start = actual_pos.saturating_sub(850);
    let context = safe_slice(
        content,
        window_start,
        (actual_pos - window_start) + stmt_end + 350,
    );
    let is_exempt = context.contains("SQL-SELECT-TENANT-EXEMPT")
        || context.contains("local-first:vault-writer")
        || context.contains("compliance:ignore")
        || context.contains("is_admin")
        || context.contains("admin dashboard")
        || context.contains("ADMIN-OPS-SELECT")
        || context.contains("impl CrudRepository")
        || context.contains("impl PaginatedRepository")
        || context.contains("fn list(")
        || context.contains("fn list_paginated(");
    if is_exempt {
        return true;
    }
    if snippet_upper.contains(" WHERE ") {
        return true;
    }
    let after_stmt = safe_slice(content, actual_pos + stmt_end, 400).to_uppercase();
    after_stmt.contains("WHERE ")
        || after_stmt.contains("WHERE_CLAUSE")
        || after_stmt.contains("PUSH_STR(\" WHERE")
        || snippet_upper.contains("{WHERE_CLAUSE}")
        || context.to_uppercase().contains("WHERE_CLAUSE")
}

/// Scans a single Rust source string for unscoped `SELECT ... FROM <multi_tenant_table>` queries.
pub fn scan_sql_select_bleed_in_source(
    rel_path: &Path,
    content: &str,
    catalog: &SchemaCatalog,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let (mut findings, mut total_scanned, upper, mut search_idx) =
        (Vec::new(), 0usize, content.to_ascii_uppercase(), 0usize);
    while let Some(pos) = upper[search_idx..].find("SELECT ") {
        let actual_pos = search_idx + pos;
        search_idx = actual_pos + 7;
        let line_start = content[..actual_pos].rfind('\n').map_or(0, |i| i + 1);
        let line_prefix = content[line_start..actual_pos].trim_start();
        let prefix_ctx = safe_slice(content, actual_pos.saturating_sub(140), 140);
        if line_prefix.starts_with("//")
            || line_prefix.starts_with("/*")
            || line_prefix.starts_with('*')
            || prefix_ctx.contains("const SELECT_")
            || prefix_ctx.contains("fn list(")
            || prefix_ctx.contains("fn list_paginated(")
        {
            continue;
        }
        let raw_snippet = safe_slice(content, actual_pos, 1200);
        let stmt_end = raw_snippet
            .find('"')
            .unwrap_or(raw_snippet.len())
            .min(raw_snippet.find(';').unwrap_or(raw_snippet.len()));
        let snippet = &raw_snippet[..stmt_end];
        let snippet_upper = snippet.to_uppercase();
        if snippet_upper.contains("COUNT(*)") {
            continue;
        }
        if let Some(from_pos) = snippet_upper.find(" FROM ") {
            let table_name = snippet[from_pos + 6..]
                .trim_start()
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ';'))
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '[' | ']'))
                .to_lowercase();
            if let Some(owner) = catalog.get_table_owner_column(&table_name) {
                total_scanned += 1;
                if !select_has_owner_or_scope_guard(
                    content,
                    actual_pos,
                    stmt_end,
                    snippet,
                    &snippet_upper,
                    owner,
                ) {
                    findings.push(ConstructCoverageFinding {
                        rule_code: "SQL-SELECT-TENANT-AUTO".to_string(),
                        file_path: rel_path.to_path_buf(),
                        line_number: content[..actual_pos].lines().count(),
                        table_name,
                        construct_type: "SELECT FROM".to_string(),
                        description: format!(
                            "Multi-tenant table read lacks explicit owner '{owner}' or scoped WHERE predicate"
                        ),
                    });
                }
            }
        }
    }
    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

/// Bleeding scanner: scans repository DB modules for unscoped multi-tenant SQL SELECT queries.
pub fn scan_sql_select_bleed(
    root: &Path,
    catalog: &SchemaCatalog,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let tracked = crate::discovery::collect_git_tracked_files(root);
    let per_file: Vec<(usize, Vec<ConstructCoverageFinding>)> = tracked
        .par_iter()
        .filter_map(|rel_path| {
            if is_bleed_skipped_path(
                rel_path,
                &["rs"],
                &[
                    "crud.rs",
                    "paginated.rs",
                    "governance",
                    "compliance",
                    "pool/mod.rs",
                ],
            ) {
                return None;
            }
            let path_low = rel_path.to_string_lossy().to_lowercase();
            let is_shared_store_module = path_low.contains("adapters/src/db/")
                || path_low.contains("mcp/src/db/")
                || path_low.ends_with("/outbox.rs")
                || path_low.ends_with("/cell_store.rs")
                || path_low.ends_with("/ai_gsd.rs");
            if !is_shared_store_module {
                return None;
            }
            let content = read_prod_content(root, rel_path)?;
            let (scanned, _, file_findings) =
                scan_sql_select_bleed_in_source(rel_path, &content, catalog);
            Some((scanned, file_findings))
        })
        .collect();
    let mut total_scanned = 0usize;
    let mut findings = Vec::new();
    for (s, ff) in per_file {
        total_scanned += s;
        findings.extend(ff);
    }
    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

/// Scans for UPDATE or DELETE execution sites that silently discard rows_affected results
pub fn scan_silent_noop_writes(root: &Path) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let mut findings = Vec::new();
    let mut total_scanned: usize = 0;
    let tracked = crate::discovery::collect_git_tracked_files(root);

    for rel_path in &tracked {
        if is_bleed_skipped_path(rel_path, &["rs"], &[]) {
            continue;
        }

        let Some(content) = read_prod_content(root, rel_path) else {
            continue;
        };

        let lines: Vec<&str> = content.lines().collect();
        for (line_idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with("///") || trimmed.starts_with('*') {
                continue;
            }
            let has_exec =
                trimmed.contains(".execute(") || trimmed.contains(".execute_with_params(");
            if has_exec {
                // If the execute is executing a variable (e.g. &query, query, &sql, sql),
                // inspect the SQL builder statements in the current function leading up to this execute.
                let mut fn_start_idx = line_idx.saturating_sub(45);
                for i in (fn_start_idx..line_idx).rev() {
                    let l = lines[i].trim();
                    if l.contains("fn ")
                        && (l.starts_with("pub") || l.starts_with("async") || l.starts_with("fn "))
                    {
                        fn_start_idx = i;
                        break;
                    }
                }

                let mut stmt_lines = Vec::new();
                for l in lines.iter().skip(line_idx).take(25) {
                    stmt_lines.push(*l);
                    if l.contains(';') {
                        break;
                    }
                }
                let forward_stmt = stmt_lines.join(" ");

                let exec_head = lines
                    .iter()
                    .skip(line_idx)
                    .take(3)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(" ");
                let is_exec_var = exec_head.contains("query")
                    || exec_head.contains("sql")
                    || exec_head.contains(".execute_with_params(");

                let sql_context = if is_exec_var {
                    let backward = lines[fn_start_idx..=line_idx].join(" ");
                    format!("{backward} {forward_stmt}")
                } else {
                    forward_stmt
                };

                let is_conditional_mutation = ((sql_context.contains("UPDATE ")
                    || sql_context.contains("DELETE FROM "))
                    && sql_context.contains("WHERE ")
                    && (sql_context.contains("status !=")
                        || sql_context.contains("status NOT IN")))
                    || (sql_context.contains("DO UPDATE SET")
                        && sql_context.find("DO UPDATE SET").is_some_and(|pos| {
                            sql_context[pos..].contains("WHERE ")
                                && sql_context[pos..].contains("excluded.")
                        }));

                if is_conditional_mutation {
                    total_scanned += 1;
                    let lookahead_window = lines
                        .iter()
                        .skip(line_idx.saturating_sub(5))
                        .take(stmt_lines.len() + 15)
                        .copied()
                        .collect::<Vec<_>>()
                        .join("\n");
                    let is_checked = lookahead_window.contains("rows_affected")
                        || lookahead_window.contains("rows > 0")
                        || lookahead_window.contains("rows ==")
                        || lookahead_window.contains("rows_cert")
                        || lookahead_window.contains("rows_req")
                        || lookahead_window.contains("tagged_rows")
                        || lookahead_window.contains("affected")
                        || lookahead_window.contains("let rows")
                        || lookahead_window.contains("let count")
                        || lookahead_window.contains("let _rows")
                        || lookahead_window.contains("POT-007")
                        || lookahead_window.contains("best-effort")
                        || lookahead_window.contains("NOOP-EXEMPT")
                        || lookahead_window.contains("compliance:ignore");

                    if !is_checked {
                        findings.push(ConstructCoverageFinding {
                            rule_code: "SQL-SILENT-NOOP-AUTO".to_string(),
                            file_path: rel_path.clone(),
                            line_number: line_idx + 1,
                            table_name: "mutation".to_string(),
                            construct_type: "EXECUTE MUTATION".to_string(),
                            description: "Conditional state-changing SQL execute drops rows_affected count without validating successful write".to_string(),
                        });
                    }
                }
            }
        }
    }

    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

/// Scans for floating point arithmetic without boundary checks and unchecked power/cast hazards
pub fn scan_numerical_hazards(root: &Path) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let tracked = crate::discovery::collect_git_tracked_files(root);
    let per_file: Vec<(usize, Vec<ConstructCoverageFinding>)> = tracked
        .par_iter()
        .filter_map(|rel_path| {
            if is_bleed_skipped_path(rel_path, &["rs"], &["example", "doctor"]) {
                return None;
            }
            let raw_content = read_prod_content(root, rel_path)?;
            let content = crate::boundary_rules::strip_rust_line_comments_quote_aware(&raw_content);
            let path_str_low = rel_path.to_string_lossy().to_lowercase();
            let lines: Vec<&str> = content.lines().collect();
            let mut local_scanned = 0usize;
            let mut local_findings = Vec::new();

            for (line_idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                if ["//", "///", "/*", "*", "\""]
                    .iter()
                    .any(|p| trimmed.starts_with(p))
                {
                    continue;
                }
                if trimmed.contains(".powf(") {
                    local_scanned += 1;
                    check_powf_bounds(&lines, line_idx, trimmed, rel_path, &mut local_findings);
                }
                if !path_str_low.contains("sim-")
                    && trimmed.contains(" / ")
                    && !trimmed.ends_with('\\')
                    && !line_has_slash_in_string(trimmed)
                {
                    check_unchecked_division(
                        &lines,
                        line_idx,
                        trimmed,
                        rel_path,
                        &mut local_scanned,
                        &mut local_findings,
                    );
                }
            }
            Some((local_scanned, local_findings))
        })
        .collect();

    let mut total_scanned = 0usize;
    let mut findings = Vec::new();
    for (s, ff) in per_file {
        total_scanned += s;
        findings.extend(ff);
    }

    let guarded = total_scanned.saturating_sub(findings.len());
    (total_scanned, guarded, findings)
}

fn check_powf_bounds(
    lines: &[&str],
    line_idx: usize,
    trimmed: &str,
    rel_path: &Path,
    findings: &mut Vec<ConstructCoverageFinding>,
) {
    let lookbehind = lines
        .iter()
        .take(line_idx + 1)
        .rev()
        .take(15)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    let is_safe = ["is_finite", ".max(0.0)", ".max(1e-", "NUM-SAFE"]
        .iter()
        .any(|g| lookbehind.contains(g))
        || ["2.0_f64.powf", "0.9f32", "NUM-SAFE"]
            .iter()
            .any(|g| trimmed.contains(g));
    if !is_safe {
        findings.push(ConstructCoverageFinding {
            rule_code: "NUM-POWF-UNBOUNDED".to_string(),
            file_path: rel_path.to_path_buf(),
            line_number: line_idx + 1,
            table_name: "float".to_string(),
            construct_type: "POWF".to_string(),
            description:
                "Float .powf invocation without prior is_finite() or non-negative domain bounding"
                    .to_string(),
        });
    }
}

fn check_unchecked_division(
    lines: &[&str],
    line_idx: usize,
    trimmed: &str,
    rel_path: &Path,
    total_scanned: &mut usize,
    findings: &mut Vec<ConstructCoverageFinding>,
) {
    let parts: Vec<&str> = trimmed.split(" / ").collect();
    if parts.len() < 2 {
        return;
    }
    let denom_expr = parts[1]
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
        .next()
        .unwrap_or("");
    let base_denom = denom_expr.split('.').next().unwrap_or("");
    if is_const_or_safe_denominator(parts[1], base_denom) {
        return;
    }
    *total_scanned += 1;
    let context = lines
        .iter()
        .skip(line_idx.saturating_sub(25))
        .take(30)
        .copied()
        .collect::<Vec<_>>()
        .join("\n");
    if !context_has_zero_guard(&context, denom_expr, base_denom) {
        findings.push(ConstructCoverageFinding {
            rule_code: "NUM-DIV-ZERO-UNCHECKED".to_string(),
            file_path: rel_path.to_path_buf(),
            line_number: line_idx + 1,
            table_name: "arithmetic".to_string(),
            construct_type: "DIVISION".to_string(),
            description: format!(
                "Arithmetic division by variable '{denom_expr}' lacks visible zero/floor guard"
            ),
        });
    }
}

/// Scans production Rust and non-UI TypeScript files for declared public functions and verifies test coverage
fn scan_rust_public_symbols(
    rel_path: &Path,
    content: &str,
    ident_set: &HashSet<&str>,
    test_corpus: &str,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let prod_content = crate::ast::strip_cfg_test_blocks(content);
    let inline_tests = content
        .find("#[cfg(test)]")
        .map_or("", |pos| &content[pos..]);
    let mut total_symbols = 0usize;
    let mut tested_symbols = 0usize;
    let mut file_findings = Vec::new();
    for (line_idx, line) in prod_content.lines().enumerate() {
        let trimmed = line.trim();
        if (!trimmed.starts_with("pub fn ") && !trimmed.starts_with("pub async fn "))
            || trimmed.contains("CANARY")
        {
            continue;
        }
        let after_fn = trimmed
            .strip_prefix("pub async fn ")
            .or_else(|| trimmed.strip_prefix("pub fn "))
            .unwrap_or(trimmed);
        let fn_name = after_fn
            .split(|c: char| c == '(' || c == '<' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if fn_name.is_empty() || fn_name == "new" || fn_name == "default" {
            continue;
        }
        total_symbols += 1;
        if ident_set.contains(fn_name)
            || inline_tests.contains(fn_name)
            || test_corpus.contains(fn_name)
        {
            tested_symbols += 1;
        } else if file_findings.len() < 10 {
            file_findings.push(ConstructCoverageFinding {
                rule_code: "SYMBOL-UNTESTED-AUTO".to_string(),
                file_path: rel_path.to_path_buf(),
                line_number: line_idx + 1,
                table_name: fn_name.to_string(),
                construct_type: "PUBLIC_FN".to_string(),
                description: format!(
                    "Public API function '{fn_name}' has zero direct callgraph test coverage"
                ),
            });
        }
    }
    (total_symbols, tested_symbols, file_findings)
}

fn scan_ts_public_symbols(
    rel_path: &Path,
    content: &str,
    ident_set: &HashSet<&str>,
    test_corpus: &str,
) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let prod_ts = crate::ast::strip_js_ts_comments_quote_aware(content);
    let mut total_symbols = 0usize;
    let mut tested_symbols = 0usize;
    let mut file_findings = Vec::new();
    for (line_idx, line) in prod_ts.lines().enumerate() {
        let trimmed = line.trim();
        if (!trimmed.starts_with("export function ")
            && !trimmed.starts_with("export async function "))
            || trimmed.contains("CANARY")
        {
            continue;
        }
        let after_fn = trimmed
            .strip_prefix("export async function ")
            .or_else(|| trimmed.strip_prefix("export function "))
            .unwrap_or(trimmed);
        let fn_name = after_fn
            .split(|c: char| c == '(' || c == '<' || c.is_whitespace())
            .next()
            .unwrap_or("");
        if fn_name.is_empty() {
            continue;
        }
        total_symbols += 1;
        if ident_set.contains(fn_name) || test_corpus.contains(fn_name) {
            tested_symbols += 1;
        } else if file_findings.len() < 10 {
            file_findings.push(ConstructCoverageFinding {
                rule_code: "SYMBOL-UNTESTED-AUTO".to_string(),
                file_path: rel_path.to_path_buf(),
                line_number: line_idx + 1,
                table_name: fn_name.to_string(),
                construct_type: "PUBLIC_FN".to_string(),
                description: format!(
                    "Exported TS function '{fn_name}' has zero direct callgraph test coverage"
                ),
            });
        }
    }
    (total_symbols, tested_symbols, file_findings)
}

pub fn scan_uncalled_public_symbols(root: &Path) -> (usize, usize, Vec<ConstructCoverageFinding>) {
    let tracked = crate::discovery::collect_git_tracked_files(root);

    // Build whole-workspace test corpus in parallel for cross-file and integration test matching
    let test_chunks: Vec<String> = tracked
        .par_iter()
        .filter_map(|rel_path| {
            let path_str = rel_path.to_string_lossy();
            if path_str.contains("test")
                || path_str.contains("spec")
                || crate::provenance::is_test_or_mock_path(rel_path)
            {
                let abs_path = root.join(rel_path);
                std::fs::read_to_string(&abs_path).ok()
            } else {
                None
            }
        })
        .collect();
    let total_test_bytes: usize = test_chunks.iter().map(|c| c.len() + 1).sum();
    let mut test_corpus = String::with_capacity(total_test_bytes);
    for chunk in &test_chunks {
        test_corpus.push_str(chunk);
        test_corpus.push('\n');
    }
    drop(test_chunks);

    // Pre-index identifier tokens so exact-match symbols resolve in O(1) without 20MB substring scans
    let mut ident_set: HashSet<&str> = HashSet::with_capacity(131_072);
    let bytes = test_corpus.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        while idx < bytes.len() && !(bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
            idx += 1;
        }
        let start = idx;
        while idx < bytes.len() && (bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_') {
            idx += 1;
        }
        if idx > start {
            if let Ok(tok) = std::str::from_utf8(&bytes[start..idx]) {
                ident_set.insert(tok);
            }
        }
    }

    let per_file: Vec<(usize, usize, Vec<ConstructCoverageFinding>)> = tracked
        .par_iter()
        .filter_map(|rel_path| {
            let ext = rel_path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "rs" && ext != "ts" && ext != "tsx" {
                return None;
            }
            if crate::provenance::is_test_or_mock_path(rel_path) {
                return None;
            }
            let path_low = rel_path
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            if (ext == "ts" || ext == "tsx")
                && (path_low.ends_with(".d.ts")
                    || path_low.contains("/app/")
                    || path_low.starts_with("app/")
                    || path_low.contains("/pages/")
                    || path_low.starts_with("pages/")
                    || path_low.contains("/components/")
                    || path_low.starts_with("components/")
                    || path_low.ends_with("middleware.ts")
                    || path_low.ends_with("next.config.ts"))
            {
                return None;
            }

            let abs_path = root.join(rel_path);
            let content = std::fs::read_to_string(&abs_path).ok()?;
            let (total_symbols, tested_symbols, file_findings) = if ext == "rs" {
                scan_rust_public_symbols(rel_path, &content, &ident_set, &test_corpus)
            } else {
                scan_ts_public_symbols(rel_path, &content, &ident_set, &test_corpus)
            };

            Some((total_symbols, tested_symbols, file_findings))
        })
        .collect();

    let mut total_symbols = 0usize;
    let mut tested_symbols = 0usize;
    let mut findings = Vec::new();
    for (t, s, ff) in per_file {
        total_symbols += t;
        tested_symbols += s;
        if findings.len() < 10 {
            let rem = 10 - findings.len();
            findings.extend(ff.into_iter().take(rem));
        }
    }

    (total_symbols, tested_symbols, findings)
}

/// Construct-level coverage metrics report (L5 across all 6 hazard classes)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConstructCoverageReport {
    pub total_tables_discovered: usize,
    pub multi_tenant_tables_count: usize,
    pub total_upsert_constructs_scanned: usize,
    pub guarded_upsert_constructs: usize,
    pub total_update_constructs_scanned: usize,
    pub guarded_update_constructs: usize,
    pub total_delete_constructs_scanned: usize,
    pub guarded_delete_constructs: usize,
    pub total_select_constructs_scanned: usize,
    pub guarded_select_constructs: usize,
    pub total_numerical_sites_scanned: usize,
    pub safe_numerical_sites: usize,
    pub total_public_symbols_scanned: usize,
    pub tested_public_symbols: usize,
    pub construct_coverage_pct: f64,
    #[serde(default)]
    pub untested_symbol_samples: Vec<ConstructCoverageFinding>,
    pub findings: Vec<ConstructCoverageFinding>,
}

/// Executes full construct-level coverage and schema invariant scan across all 7 hazard classes
pub fn evaluate_construct_coverage(root: &Path) -> ConstructCoverageReport {
    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let ws_digest = crate::cache::workspace_stat_digest(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);
    if let Some((cached_d, ref rep)) = cache.cached_coverage_bleed {
        if cached_d == ws_digest {
            return rep.clone();
        }
    }
    let catalog = SchemaCatalog::discover(root);
    let (
        (
            (
                (upsert_total, upsert_guarded, upsert_findings),
                (update_total, update_guarded, update_findings),
            ),
            (
                (delete_total, delete_guarded, delete_findings),
                (select_total, select_guarded, select_findings),
            ),
        ),
        (
            ((noop_total, noop_guarded, noop_findings), (num_total, num_guarded, num_findings)),
            ((sym_total, sym_tested, sym_findings), col_findings),
        ),
    ) = rayon::join(
        || {
            rayon::join(
                || {
                    rayon::join(
                        || scan_sql_upsert_bleed(root, &catalog),
                        || scan_sql_update_bleed(root, &catalog),
                    )
                },
                || {
                    rayon::join(
                        || scan_sql_delete_bleed(root, &catalog),
                        || scan_sql_select_bleed(root, &catalog),
                    )
                },
            )
        },
        || {
            rayon::join(
                || {
                    rayon::join(
                        || scan_silent_noop_writes(root),
                        || scan_numerical_hazards(root),
                    )
                },
                || {
                    rayon::join(
                        || scan_uncalled_public_symbols(root),
                        || scan_schema_query_column_bijection(root, &catalog),
                    )
                },
            )
        },
    );

    let multi_tenant_count = catalog
        .tables
        .values()
        .filter(|t| !t.owner_columns.is_empty())
        .count();

    let total_hazards = upsert_total
        + update_total
        + delete_total
        + select_total
        + noop_total
        + num_total
        + sym_total;
    let total_guarded = upsert_guarded
        + update_guarded
        + delete_guarded
        + select_guarded
        + noop_guarded
        + num_guarded
        + sym_tested;

    let coverage_pct = if total_hazards > 0 {
        ((total_guarded as f64 / total_hazards as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };

    let mut all_findings = Vec::new();
    all_findings.extend(upsert_findings);
    all_findings.extend(update_findings);
    all_findings.extend(delete_findings);
    all_findings.extend(select_findings);
    all_findings.extend(noop_findings);
    all_findings.extend(num_findings);
    all_findings.extend(col_findings);

    let report = ConstructCoverageReport {
        total_tables_discovered: catalog.tables.len(),
        multi_tenant_tables_count: multi_tenant_count,
        total_upsert_constructs_scanned: upsert_total,
        guarded_upsert_constructs: upsert_guarded,
        total_update_constructs_scanned: update_total,
        guarded_update_constructs: update_guarded,
        total_delete_constructs_scanned: delete_total,
        guarded_delete_constructs: delete_guarded,
        total_select_constructs_scanned: select_total,
        guarded_select_constructs: select_guarded,
        total_numerical_sites_scanned: num_total,
        safe_numerical_sites: num_guarded,
        total_public_symbols_scanned: sym_total,
        tested_public_symbols: sym_tested,
        construct_coverage_pct: coverage_pct.clamp(0.0, 100.0),
        untested_symbol_samples: sym_findings.into_iter().take(25).collect(),
        findings: all_findings,
    };
    cache.cached_coverage_bleed = Some((ws_digest, report.clone()));
    crate::cache::save_layer_cache(root, &cache);
    report
}

fn step_sql_quote_state(
    bytes: &[u8],
    i: &mut usize,
    in_single: &mut bool,
    in_double: &mut bool,
    paren_depth: &mut usize,
) -> bool {
    let b = bytes[*i];
    if *in_single {
        if b == b'\'' {
            if *i + 1 < bytes.len() && bytes[*i + 1] == b'\'' {
                *i += 2;
                return true;
            }
            *in_single = false;
        }
        *i += 1;
        return true;
    }
    if *in_double {
        if b == b'"' && (*i == 0 || bytes[*i - 1] != b'\\') {
            *in_double = false;
        }
        *i += 1;
        return true;
    }
    match b {
        b'\'' => *in_single = true,
        b'"' => *in_double = true,
        b'(' => *paren_depth += 1,
        b')' => *paren_depth = paren_depth.saturating_sub(1),
        _ => return false,
    }
    *i += 1;
    true
}

fn sql_clause_mentions_column(clause: &str, col: &str) -> bool {
    if col.is_empty() {
        return false;
    }
    let bytes = clause.as_bytes();
    let needle = col.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = clause[start..].find(col) {
        let idx = start + rel;
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after_idx = idx + needle.len();
        let after_ok = after_idx >= bytes.len()
            || !(bytes[after_idx].is_ascii_alphanumeric() || bytes[after_idx] == b'_');
        if before_ok && after_ok {
            let rest = clause[after_idx..].trim_start();
            let rest_up = rest.to_ascii_uppercase();
            if rest.starts_with('=')
                || rest.starts_with("!=")
                || rest_up.starts_with("IN")
                || rest_up.starts_with("IS ")
                || (idx > 0 && bytes[idx - 1] == b'.')
                || (idx > 0 && bytes[idx - 1] == b'(')
            {
                return true;
            }
        }
        start = idx + needle.len();
    }
    false
}

fn is_strict_delete_owner_table(table_name: &str) -> bool {
    matches!(
        table_name,
        "deletion_requests"
            | "in_app_notifications"
            | "notifications"
            | "scores"
            | "user_payment_methods"
            | "payments"
            | "crypto_payments"
            | "identity_verification"
            | "scoring_models"
            | "generated_reports"
            | "tickets"
            | "webhook_events"
            | "user_offer_engagements"
            | "consumer_preferences"
            | "webauthn_credentials"
            | "workflows"
            | "disputes"
            | "accounts"
            | "correlation_insights"
            | "report_shares"
            | "provider_teams"
            | "kilt_dids"
            | "provider_offers"
            | "payment_intents"
            | "payment_receipts"
            | "transaction_intents"
            | "bridge_transfers"
            | "gateway_sessions"
            | "share_access_log"
            | "governance_votes"
            | "governance_proposals"
            | "governance_delegations"
            | "governance_treasury_transactions"
            | "compliance_scans"
            | "crypto_payment_intents"
            | "data_requests"
            | "approved_credit_sections"
            | "revery_report_staging"
            | "revery_score_history"
            | "revery_alerts"
            | "ip_events"
            | "ip_assets"
            | "staged_oauth_payloads"
    )
}

fn is_scoped_delete_where(table_name: &str, owner: &str, pk: &str, where_clause: &str) -> bool {
    if is_strict_delete_owner_table(table_name) {
        return sql_clause_mentions_column(where_clause, owner)
            || sql_clause_mentions_column(where_clause, "user_id")
            || sql_clause_mentions_column(where_clause, "tenant_id")
            || sql_clause_mentions_column(where_clause, "provider_id");
    }
    is_scoped_owner_or_row_key(table_name, owner, pk, where_clause)
}

fn is_scoped_owner_or_row_key(table_name: &str, owner: &str, pk: &str, where_clause: &str) -> bool {
    let has_tenant_or_user = sql_clause_mentions_column(where_clause, owner)
        || sql_clause_mentions_column(where_clause, "user_id")
        || sql_clause_mentions_column(where_clause, "tenant_id");
    if matches!(
        table_name,
        "deletion_requests" | "in_app_notifications" | "notifications" | "scores"
    ) {
        return has_tenant_or_user;
    }
    let table_unique_key = match table_name {
        "webauthn_credentials" => Some("credential_id"),
        "provider_settlement_accounts" => Some("account_id"),
        "reward_redemptions" => Some("order_id"),
        "report_shares" => Some("report_id"),
        "webhook_events" => Some("event_id"),
        "generated_reports" => Some("public_id"),
        "user_profile" => Some("object_id"),
        _ => None,
    };
    has_tenant_or_user
        || sql_clause_mentions_column(where_clause, "id")
        || sql_clause_mentions_column(where_clause, pk)
        || sql_clause_mentions_column(where_clause, "rowid")
        || sql_clause_mentions_column(where_clause, "azure_id")
        || sql_clause_mentions_column(where_clause, "platform_user_id")
        || sql_clause_mentions_column(where_clause, "consumer_id")
        || sql_clause_mentions_column(where_clause, "phone_number")
        || (table_name == "reward_redemptions"
            && sql_clause_mentions_column(where_clause, "reward_id"))
        || table_unique_key.is_some_and(|k| sql_clause_mentions_column(where_clause, k))
}

fn strip_update_set_tail_clauses(s: &str) -> &str {
    let bytes = s.as_bytes();
    let (mut in_single, mut in_double, mut paren_depth, mut i) = (false, false, 0usize, 0usize);
    while i < bytes.len() {
        if step_sql_quote_state(
            bytes,
            &mut i,
            &mut in_single,
            &mut in_double,
            &mut paren_depth,
        ) {
            continue;
        }
        if paren_depth == 0 && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            let rest = &s[i..];
            if ["WHERE", "FROM", "RETURNING", "ORDER", "LIMIT"]
                .iter()
                .any(|kw| {
                    rest.len() > kw.len()
                        && rest[..kw.len()].eq_ignore_ascii_case(kw)
                        && rest.as_bytes()[kw.len()].is_ascii_whitespace()
                })
            {
                return &s[..i];
            }
        }
        i += 1;
    }
    s
}

fn split_sql_set_assignments(set_body: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = set_body.as_bytes();
    let (mut in_single, mut in_double, mut paren_depth, mut start, mut i) =
        (false, false, 0usize, 0usize, 0usize);
    while i < bytes.len() {
        if step_sql_quote_state(
            bytes,
            &mut i,
            &mut in_single,
            &mut in_double,
            &mut paren_depth,
        ) {
            continue;
        }
        if bytes[i] == b',' && paren_depth == 0 {
            out.push(&set_body[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start < set_body.len() {
        out.push(&set_body[start..]);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn check_sql_col_bijection_list<'a>(
    rel_path: &Path,
    tbl: &str,
    schema_cols: &[String],
    line_no: usize,
    construct_type: &str,
    desc_verb: &str,
    cols: impl Iterator<Item = &'a str>,
    findings: &mut Vec<ConstructCoverageFinding>,
) {
    for raw_col in cols {
        let col = raw_col
            .trim()
            .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '[' | ']'))
            .to_ascii_lowercase();
        if col.is_empty() || !col.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        if !schema_cols.contains(&col) {
            findings.push(ConstructCoverageFinding {
                rule_code: "SCHEMA-QUERY-COLUMN-BIJECTION-001".to_string(),
                file_path: rel_path.to_path_buf(),
                line_number: line_no,
                table_name: tbl.to_string(),
                construct_type: construct_type.to_string(),
                description: format!(
                    "SQL {desc_verb} on '{tbl}' {col_op} column '{col}' which is absent from discovered schema",
                    col_op = if construct_type == "INSERT_COLUMN" { "references" } else { "sets" }
                ),
            });
        }
    }
}

fn resolve_target_schema_cols<'a>(
    catalog: &'a SchemaCatalog,
    tbl: &str,
    is_js_ts: bool,
) -> Option<&'a [String]> {
    let info = catalog.tables.get(tbl)?;
    let schema_cols = if !is_js_ts && !info.canonical_columns.is_empty() {
        &info.canonical_columns
    } else {
        &info.columns
    };
    if (!is_js_ts && info.file_path.extension().and_then(|e| e.to_str()) != Some("sql"))
        || schema_cols.is_empty()
    {
        return None;
    }
    Some(schema_cols)
}

fn check_insert_columns_against_catalog(
    rel_path: &Path,
    prod_content: &str,
    catalog: &SchemaCatalog,
    findings: &mut Vec<ConstructCoverageFinding>,
) {
    static INSERT_COLS_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?is)INSERT\s+(?:OR\s+IGNORE\s+|OR\s+REPLACE\s+)?INTO\s+(?:[a-zA-Z0-9_]+\.)?[`"\[]?([a-zA-Z0-9_]+)[`"\]]?\s*\(([^)]+)\)\s*(?:VALUES|SELECT)"#)
            .unwrap_or_else(|_| unreachable!())
    });
    static UPDATE_SET_RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?is)\bUPDATE\s+(?:[a-zA-Z0-9_]+\.)?[`"\[]?([a-zA-Z0-9_]+)[`"\]]?(?:\s+(?:AS\s+)?[a-zA-Z0-9_]+)?\s+SET\s+([^;`"]{3,1200})"#)
            .unwrap_or_else(|_| unreachable!())
    });
    let is_js_ts = matches!(
        rel_path.extension().and_then(|e| e.to_str()),
        Some("js" | "ts")
    );
    for cap in INSERT_COLS_RE.captures_iter(prod_content) {
        let tbl = cap[1].to_ascii_lowercase();
        let Some(schema_cols) = resolve_target_schema_cols(catalog, &tbl, is_js_ts) else {
            continue;
        };
        let line_no = prod_content[..cap.get(0).map_or(0, |m| m.start())]
            .lines()
            .count()
            .max(1);
        check_sql_col_bijection_list(
            rel_path,
            &tbl,
            schema_cols,
            line_no,
            "INSERT_COLUMN",
            "write",
            cap[2].split(','),
            findings,
        );
    }
    for cap in UPDATE_SET_RE.captures_iter(prod_content) {
        let tbl = cap[1].to_ascii_lowercase();
        let Some(schema_cols) = resolve_target_schema_cols(catalog, &tbl, is_js_ts) else {
            continue;
        };
        let set_body = strip_update_set_tail_clauses(&cap[2]);
        if set_body.contains('{') || set_body.contains('}') {
            continue;
        }
        let line_no = prod_content[..cap.get(0).map_or(0, |m| m.start())]
            .lines()
            .count()
            .max(1);
        let lhs_cols = split_sql_set_assignments(set_body)
            .into_iter()
            .filter_map(|assign| assign.split_once('='))
            .map(|(lhs, _)| lhs.trim().rsplit('.').next().unwrap_or(""));
        check_sql_col_bijection_list(
            rel_path,
            &tbl,
            schema_cols,
            line_no,
            "UPDATE_COLUMN",
            "UPDATE",
            lhs_cols,
            findings,
        );
    }
}

pub fn scan_schema_query_column_bijection(
    root: &Path,
    catalog: &SchemaCatalog,
) -> Vec<ConstructCoverageFinding> {
    let inv = crate::structure::WorkspaceInventory::discover(root);
    let files = inv.collect_canonical_files(root);
    files
        .par_iter()
        .filter_map(|abs_path| {
            let rel = abs_path.strip_prefix(root).unwrap_or(abs_path);
            if is_bleed_skipped_path(
                rel,
                &["rs", "ts", "js"],
                &["platform_database/operations.rs", "plaid_freshness.rs"],
            ) {
                return None;
            }
            let prod = read_prod_content(root, rel)?;
            let ext = rel.extension().and_then(|e| e.to_str()).unwrap_or("");
            let cleaned = if matches!(ext, "ts" | "js") {
                crate::ast::strip_js_ts_comments_quote_aware(&prod)
            } else {
                prod
            };
            let mut local = Vec::new();
            check_insert_columns_against_catalog(rel, &cleaned, catalog, &mut local);
            Some(local)
        })
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_create_table_with_owners() {
        let ddl = "CREATE TABLE payment_intents (\nintent_id TEXT PRIMARY KEY,\nuser_id TEXT NOT NULL,\namount INTEGER,\nstatus TEXT\n);";
        let parsed = SchemaCatalog::parse_create_table_snippet(ddl);
        assert!(parsed.is_some());
        let (name, pk, owners, status) = parsed.unwrap();
        assert_eq!(name, "payment_intents");
        assert_eq!(pk, "intent_id");
        assert_eq!(owners, vec!["user_id".to_string()]);
        assert_eq!(status, Some("status".to_string()));
    }

    #[test]
    fn test_resolve_upsert_target_with_inline_columns() {
        let catalog = SchemaCatalog::default();
        let snippet = "INSERT INTO custom_orders (order_id, user_id, amount) VALUES (?1, ?2, ?3) ON CONFLICT(order_id) DO UPDATE SET amount = excluded.amount";
        let target = resolve_upsert_target(snippet, &catalog);
        assert!(target.is_some());
        let (table, _pk, owners) = target.unwrap();
        assert_eq!(table, "custom_orders");
        assert_eq!(owners, vec!["user_id".to_string()]);
    }

    #[test]
    fn test_schema_query_column_bijection_catches_invalid_column() {
        let mut catalog = SchemaCatalog::default();
        let ddl = "CREATE TABLE crypto_payments (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, amount TEXT NOT NULL);";
        let (name, pk, owners, status) = SchemaCatalog::parse_create_table_snippet(ddl).unwrap();
        let cols = SchemaCatalog::parse_create_table_columns(ddl);
        catalog.tables.insert(
            name.clone(),
            TableSchemaInfo {
                table_name: name,
                primary_key: pk,
                owner_columns: owners,
                status_column: status,
                file_path: PathBuf::from("migrations/unified_schema.sql"),
                columns: cols.clone(),
                canonical_columns: cols,
            },
        );
        let mut bad = Vec::new();
        check_insert_columns_against_catalog(
            Path::new("crates/adapters/src/db/payment/impls.rs"),
            r#"conn.execute("INSERT INTO crypto_payments (payment_id, amount_usdc) VALUES (?1, ?2)", ())"#,
            &catalog,
            &mut bad,
        );
        assert_eq!(bad.len(), 2);
        assert_eq!(bad[0].rule_code, "SCHEMA-QUERY-COLUMN-BIJECTION-001");

        let mut good = Vec::new();
        check_insert_columns_against_catalog(
            Path::new("crates/adapters/src/db/payment/impls.rs"),
            r#"conn.execute("INSERT INTO crypto_payments (id, user_id, amount) VALUES (?1, ?2, ?3)", ())"#,
            &catalog,
            &mut good,
        );
        assert!(good.is_empty());
    }

    #[test]
    fn test_sql_clause_mentions_column_rejects_item_id_substring() {
        assert!(!sql_clause_mentions_column("item_id = ?1", "id"));
        assert!(!sql_clause_mentions_column("connection_id = ?1", "id"));
        assert!(sql_clause_mentions_column("id = ?1", "id"));
        assert!(sql_clause_mentions_column("plaid_items.id = ?1", "id"));
        assert!(sql_clause_mentions_column(
            "user_id = ?1 AND item_id = ?2",
            "user_id"
        ));
    }
}
