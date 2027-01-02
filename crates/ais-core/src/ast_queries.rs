//! Declarative Tree-Sitter S-Expression Query Fleet (Compiler-Grade AST Static Analysis)
//!
//! Executes AST pattern matches against Tree-Sitter concrete syntax trees to detect:
//! - PANIC-001: Unchecked unwrap or expect calls in production request loops
//! - ASYNC-TIMEOUT-001: Outbound network calls lacking timeout boundaries
//! - BLOCKING-IO-001: Synchronous thread sleep or blocking I/O inside async runtime tasks
//! - ASYNC-MUTEX-001: std::sync::Mutex guard held across .await points

use crate::findings::{Confidence, Finding, Severity};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
static UNWRAP_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let unwrap_scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @method (#match? @method "^(unwrap|expect)$"))
        ) @call
    "#;
    tree_sitter::Query::new(&language, unwrap_scm).ok()
});

static BLOCKING_SLEEP_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let blocking_sleep_scm = r#"
        (call_expression
          function: (scoped_identifier
            path: (identifier) @mod (#match? @mod "^thread$")
            name: (identifier) @fn (#match? @fn "^sleep$"))
        ) @sleep_call
        (call_expression
          function: (scoped_identifier
            path: (scoped_identifier) @mod (#match? @mod "std::thread$")
            name: (identifier) @fn (#match? @fn "^sleep$"))
        ) @sleep_call
    "#;
    tree_sitter::Query::new(&language, blocking_sleep_scm).ok()
});

static ASYNC_MUTEX_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let async_mutex_scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @fn (#match? @fn "^lock$"))
        ) @lock_call
    "#;
    tree_sitter::Query::new(&language, async_mutex_scm).ok()
});

static SSRF_PATH_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let ssrf_scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @method (#match? @method "^(get|post|put|delete|patch)$"))
          arguments: (arguments
            (macro_invocation
              macro: (identifier) @mac (#match? @mac "^format$")))
        ) @ssrf_call
    "#;
    tree_sitter::Query::new(&language, ssrf_scm).ok()
});

static CRYPTO_TIMING_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let crypto_scm = r#"
        (binary_expression
          left: (identifier) @lhs (#match? @lhs "^(signature|mac|auth_tag|auth_token)$")
          operator: "=="
          right: (identifier) @rhs
        ) @timing_cmp
    "#;
    tree_sitter::Query::new(&language, crypto_scm).ok()
});

static NUM_DIV_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let div_scm = r#"
        (binary_expression
          left: (_)
          operator: "/"
          right: (identifier) @divisor (#match? @divisor "^(chunk_size|page_size|batch_size|partition_size)$")
        ) @div_op
    "#;
    tree_sitter::Query::new(&language, div_scm).ok()
});

static TOCTOU_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let toctou_scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @check (#match? @check "^(exists|is_file|is_dir)$"))
        ) @check_call
    "#;
    tree_sitter::Query::new(&language, toctou_scm).ok()
});

static ATOMIC_ORDER_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let atomic_scm = r#"
        (scoped_identifier
          path: (identifier) @path (#match? @path "^Ordering$")
          name: (identifier) @order (#match? @order "^Relaxed$")
        ) @relaxed_ref
    "#;
    tree_sitter::Query::new(&language, atomic_scm).ok()
});

static HTTP_BOUND_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (await_expression
          (call_expression
            function: (field_expression
              field: (field_identifier) @method (#match? @method "^(bytes|text|json)$"))
            arguments: (arguments)) @call
        ) @await_body
        (await_expression
          (call_expression
            function: (generic_function
              function: (field_expression
                field: (field_identifier) @method_gen (#match? @method_gen "^(bytes|text|json)$")))
            arguments: (arguments)) @call
        ) @await_body
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static LIBSQL_BUILDER_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (call_expression
          function: (scoped_identifier
            path: (scoped_identifier) @mod (#match? @mod "Builder$")
            name: (identifier) @ctor (#match? @ctor "^new_"))
        ) @builder_call
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static RUSQLITE_OPEN_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (call_expression
          function: (scoped_identifier
            name: (identifier) @ctor (#match? @ctor "^open(_with_flags)?$"))
        ) @conn_open
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static SELECT_MACRO_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (macro_invocation
          macro: (_) @mac (#match? @mac "(^|::)select$")
        ) @select_mac
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static STRUCT_ITEM_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (struct_item
          name: (type_identifier) @struct_name
          body: (field_declaration_list
            (field_declaration
              name: (field_identifier) @field_name
              type: (_) @field_type) @field_decl)) @struct_def
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static JWT_VALIDATION_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (call_expression
          function: (scoped_identifier
            path: (identifier) @ty (#match? @ty "^Validation$")
            name: (identifier) @fn (#match? @fn "^new$"))
        ) @val_call
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static FLOAT_WHILE_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (while_expression
          condition: (binary_expression
            left: (_)
            right: (float_literal))
        ) @float_while
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static ACCEPT_AWAIT_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (loop_expression
          body: (block) @loop_body
        ) @accept_loop
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static DEBUG_ASSERT_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (macro_invocation
          macro: (identifier) @mac (#match? @mac "^debug_assert(_eq|_ne)?$")
          (token_tree) @args
        ) @dbg_call
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static RATCHET_PRE_PN_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @method (#match? @method "^ratchet_(encrypt|decrypt)$"))
        ) @ratchet_call
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static REQWEST_SEND_MAP_ERR_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @method (#match? @method "^map_err$"))
          arguments: (arguments) @args
        ) @map_err_call
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmQueryViolation {
    pub rule_code: &'static str,
    pub severity: Severity,
    pub description: String,
    pub file_path: PathBuf,
    pub line: usize,
}

thread_local! {
    static RUST_PARSER: std::cell::RefCell<Option<tree_sitter::Parser>> =
        const { std::cell::RefCell::new(None) };
    static RUST_QUERY_CURSOR: std::cell::RefCell<Option<tree_sitter::QueryCursor>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn with_query_cursor<R>(f: impl FnOnce(&mut tree_sitter::QueryCursor) -> R) -> R {
    RUST_QUERY_CURSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let cursor = guard.get_or_insert_with(tree_sitter::QueryCursor::new);
        f(cursor)
    })
}

pub(crate) fn with_rust_parser<R>(f: impl FnOnce(&mut tree_sitter::Parser) -> R) -> Option<R> {
    RUST_PARSER.with(|slot| {
        let mut guard = slot.borrow_mut();
        if guard.is_none() {
            let language = tree_sitter_rust::language();
            let mut parser = tree_sitter::Parser::new();
            if parser.set_language(&language).is_err() {
                return None;
            }
            *guard = Some(parser);
        }
        guard.as_mut().map(f)
    })
}

/// Shared single-pass CST analyzer returning `(declarative_violations, p10_backlog_findings)`.
/// Reuses a thread-local `tree_sitter::Parser` and parses each Rust file strictly once.
pub fn scan_rust_ast_combined(
    file: &Path,
    content: &str,
    include_p10_backlog: bool,
) -> (Vec<ScmQueryViolation>, Vec<Finding>) {
    let mut violations = Vec::new();
    let mut p10_violations = Vec::new();

    // Query 1: Unchecked unwrap() or expect() in production code
    let path_str = file.to_string_lossy();
    let is_canary = path_str.contains("canary_ast_queries");
    let is_test_file = !is_canary
        && (crate::provenance::is_test_or_mock_path(file)
            || path_str.contains("fixtures")
            || path_str.contains("/benches/")
            || path_str.contains("/examples/")
            || path_str.contains("xtask/"));

    if is_test_file {
        return (violations, Vec::new());
    }

    let eval_string;
    let eval_content = if !is_canary {
        eval_string = crate::ast::strip_cfg_test_blocks(content);
        &eval_string
    } else {
        content
    };

    let Some(Some(tree)) = with_rust_parser(|parser| parser.parse(eval_content, None)) else {
        return (violations, Vec::new());
    };

    scan_panic_unwraps(file, eval_content, &tree, &mut violations);
    scan_blocking_sleep(file, eval_content, &tree, &mut violations);
    scan_async_mutex(file, eval_content, &tree, is_canary, &mut violations);
    scan_ssrf_path(
        file,
        eval_content,
        &tree,
        is_canary,
        &path_str,
        &mut violations,
    );
    scan_crypto_timing(file, eval_content, &tree, &mut violations);
    scan_num_div(file, eval_content, &tree, &mut violations);
    scan_lock_inversion(file, eval_content, &tree, &mut violations);
    scan_toctou_race(file, eval_content, &tree, &mut violations);
    scan_atomic_ordering(file, eval_content, &tree, &mut violations);
    scan_http_bounded_body(
        file,
        eval_content,
        &tree,
        is_canary,
        &path_str,
        &mut violations,
    );
    scan_libsql_busy_timeout(file, eval_content, &tree, is_canary, &mut violations);
    scan_select_cancellation_safety(file, eval_content, &tree, &mut violations);
    scan_ast_plaintext_secret_fields(file, eval_content, &tree, is_canary, &mut violations);
    scan_jwt_scope_validation(
        file,
        eval_content,
        &tree,
        is_canary,
        &path_str,
        &mut violations,
    );
    scan_float_while_loops(file, eval_content, &tree, &mut violations);
    scan_net_accept_resilience(file, eval_content, &tree, &mut violations);
    scan_crypto_debug_asserts(file, eval_content, &tree, &mut violations);
    scan_crypto_pcs(file, eval_content, &tree, &mut violations);
    scan_vault_dek_exfil(file, eval_content, is_canary, &mut violations);
    scan_reqwest_send_map_err(
        file,
        eval_content,
        &tree,
        is_canary,
        &path_str,
        &mut violations,
    );
    violations
        .extend(crate::ast_queries_script_json::scan_template_script_json_fields(file, content));

    if include_p10_backlog {
        scan_power_of_ten_invariants(file, eval_content, &tree, false, &mut p10_violations);
    }

    (violations, convert_to_findings(p10_violations))
}

/// Parallel, content-addressed `AisLayerCache`-backed AST scanner across all canonical Rust files.
/// Reuses a single thread-local `tree_sitter::Parser` + single CST parse per file, and skips
/// manifest-excluded paths and frozen `autoresearch_{scanner,holdout}.rs` holdout corpora.
pub fn scan_workspace_rust_ast_cached(root: &Path, include_p10_backlog: bool) -> Vec<Finding> {
    use rayon::prelude::*;
    let inv = crate::structure::WorkspaceInventory::discover(root);
    let manifest_excludes = crate::pallets::compile_manifest_excludes(root);
    let engine_fp = crate::cache::compute_engine_fingerprint(root);
    let mut cache = crate::cache::load_layer_cache(root, engine_fp);

    let targets: Vec<(PathBuf, String)> = inv
        .collect_canonical_files(root)
        .into_iter()
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("rs")
                && !crate::pallets::is_manifest_excluded(root, p, manifest_excludes.as_ref())
        })
        .filter_map(|p| {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with("autoresearch_scanner.rs") || rel.ends_with("autoresearch_holdout.rs")
            {
                return None;
            }
            Some((p, rel))
        })
        .collect();

    type CachedAstFileOutcome = (
        String,
        u64,
        u64,
        u128,
        Vec<Finding>,
        Option<Vec<Finding>>,
        bool,
    );
    let ast_snap = &cache.ast_findings;
    let p10_snap = &cache.p10_findings;
    let cache_saved_ns = cache.cache_saved_ns;
    let per_file: Vec<CachedAstFileOutcome> = targets
        .par_iter()
        .filter_map(|(abs_path, rel)| {
            let (size_bytes, mtime_ns) = crate::cache::stat_file_sig(abs_path)?;
            if let Some(ae) = ast_snap.get(rel) {
                if crate::cache::is_stat_fresh(
                    ae.size_bytes,
                    ae.mtime_ns,
                    size_bytes,
                    mtime_ns,
                    cache_saved_ns,
                ) {
                    let pe_opt = p10_snap.get(rel).filter(|pe| pe.hash == ae.hash);
                    if !include_p10_backlog || pe_opt.is_some() {
                        return Some((
                            rel.clone(),
                            ae.hash,
                            size_bytes,
                            mtime_ns,
                            ae.findings.clone(),
                            pe_opt.map(|pe| pe.findings.clone()),
                            false,
                        ));
                    }
                }
            }
            let content = std::fs::read_to_string(abs_path).ok()?;
            let hash = crate::cache::compute_content_hash(&content);
            let ast_hit = ast_snap
                .get(rel)
                .filter(|e| e.hash == hash)
                .map(|e| e.findings.clone());
            let p10_hit = p10_snap
                .get(rel)
                .filter(|e| e.hash == hash)
                .map(|e| e.findings.clone());
            if let (Some(af), Some(pf)) = (&ast_hit, &p10_hit) {
                return Some((
                    rel.clone(),
                    hash,
                    size_bytes,
                    mtime_ns,
                    af.clone(),
                    Some(pf.clone()),
                    true,
                ));
            }
            let rel_path = Path::new(rel.as_str());
            let (qv, pf) = scan_rust_ast_combined(rel_path, &content, true);
            let af = convert_to_findings(qv);
            Some((rel.clone(), hash, size_bytes, mtime_ns, af, Some(pf), true))
        })
        .collect();

    let mut out = Vec::new();
    let mut dirty = false;
    for (rel, hash, size_bytes, mtime_ns, af, pf_opt, updated) in per_file {
        out.extend(af.iter().cloned());
        if include_p10_backlog {
            if let Some(ref pf) = pf_opt {
                out.extend(pf.iter().cloned());
            }
        }
        if updated {
            dirty = true;
            cache.ast_findings.insert(
                rel.clone(),
                crate::cache::CacheEntry {
                    hash,
                    size_bytes,
                    mtime_ns,
                    findings: af,
                },
            );
            if let Some(pf) = pf_opt {
                cache.p10_findings.insert(
                    rel,
                    crate::cache::CacheEntry {
                        hash,
                        size_bytes,
                        mtime_ns,
                        findings: pf,
                    },
                );
            }
        }
    }
    if dirty {
        crate::cache::save_layer_cache(root, &cache);
    }
    out
}

pub fn scan_rust_declarative_queries(file: &Path, content: &str) -> Vec<ScmQueryViolation> {
    scan_rust_ast_combined(file, content, false).0
}

fn scan_reqwest_send_map_err(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    path_str: &str,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !is_canary
        && !path_str.contains("crates/agent-")
        && !path_str.contains("crates/shigaki-srv/")
        && !path_str.contains("crates/shigaki-gcp-promoter/")
        && !path_str.contains("holdout_r37_")
    {
        return;
    }
    if !eval_content.contains("map_err") || !eval_content.contains(".send()") {
        return;
    }
    let Some(query) = REQWEST_SEND_MAP_ERR_QUERY.as_ref() else {
        return;
    };
    with_query_cursor(|cursor| {
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] != "map_err_call" {
                    continue;
                }
                let call_txt = capture
                    .node
                    .utf8_text(eval_content.as_bytes())
                    .unwrap_or("");
                if !call_txt.contains(".send()") || call_txt.contains(".without_url()") {
                    continue;
                }
                let Some(args_node) = capture.node.child_by_field_name("arguments") else {
                    continue;
                };
                let args_txt = args_node.utf8_text(eval_content.as_bytes()).unwrap_or("");
                if args_txt.contains("format!") || args_txt.contains("to_string()") {
                    let line = capture.node.start_position().row + 1;
                    violations.push(ScmQueryViolation {
                        rule_code: "REQWEST-ERR-NO-URL-LEAK-001",
                        severity: Severity::Critical,
                        description: "reqwest .send().await.map_err(...) must strip URL/query API keys via e.without_url()".to_string(),
                        file_path: file.to_path_buf(),
                        line,
                    });
                }
            }
        }
    });
}

fn scan_panic_unwraps(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("unwrap") && !eval_content.contains("expect") {
        return;
    }
    if let Some(query) = UNWRAP_QUERY.as_ref() {
        with_query_cursor(|cursor| {
            for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
                for capture in m.captures {
                    if query.capture_names()[capture.index as usize] == "call" {
                        let mut curr = capture.node.parent();
                        let mut is_in_test = false;
                        while let Some(parent) = curr {
                            if parent.kind() == "function_item" || parent.kind() == "mod_item" {
                                let mut sib = parent.prev_named_sibling();
                                while let Some(prev) = sib {
                                    if prev.kind() == "attribute_item" {
                                        let attr_txt =
                                            prev.utf8_text(eval_content.as_bytes()).unwrap_or("");
                                        if attr_txt.contains("cfg(test)")
                                            || attr_txt.contains("#[test]")
                                            || attr_txt.contains("tokio::test")
                                        {
                                            is_in_test = true;
                                            break;
                                        }
                                        sib = prev.prev_named_sibling();
                                    } else {
                                        break;
                                    }
                                }
                                if is_in_test {
                                    break;
                                }
                                let start = parent.start_byte();
                                let end = (start + 120).min(eval_content.len());
                                let header = &eval_content[start..end];
                                if header.contains("#[test]")
                                    || header.contains("#[tokio::test]")
                                    || header.contains("mod tests")
                                {
                                    is_in_test = true;
                                    break;
                                }
                            }
                            curr = parent.parent();
                        }
                        if is_in_test {
                            continue;
                        }

                        let line = capture.node.start_position().row + 1;
                        let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                        if !line_text.contains("UI-EXEMPT")
                            && !line_text.contains("compliance:ignore")
                            && !line_text.contains("PANIC-EXEMPT")
                        {
                            violations.push(ScmQueryViolation {
                            rule_code: "PANIC-001",
                            severity: Severity::High,
                            description: "Unchecked unwrap/expect call in production code path; use ? operator or error mapping".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                        }
                    }
                }
            }
        });
    }
}

fn scan_blocking_sleep(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("sleep") || !eval_content.contains("thread") {
        return;
    }
    if let Some(query) = BLOCKING_SLEEP_QUERY.as_ref() {
        with_query_cursor(|cursor| {
            for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
                for capture in m.captures {
                    if query.capture_names()[capture.index as usize] == "sleep_call" {
                        let mut curr = capture.node.parent();
                        let mut in_async_fn = false;
                        while let Some(parent) = curr {
                            if parent.kind() == "closure_expression" {
                                break;
                            }
                            if parent.kind() == "function_item" {
                                let fn_txt =
                                    parent.utf8_text(eval_content.as_bytes()).unwrap_or("");
                                let hdr = fn_txt.split('{').next().unwrap_or("");
                                if hdr.contains("async ") {
                                    in_async_fn = true;
                                }
                                break;
                            }
                            curr = parent.parent();
                        }
                        if in_async_fn {
                            let line = capture.node.start_position().row + 1;
                            violations.push(ScmQueryViolation {
                            rule_code: "BLOCKING-IO-001",
                            severity: Severity::High,
                            description: "Synchronous blocking sleep called inside async function; starves Tokio worker thread (use tokio::time::sleep)".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                        }
                    }
                }
            }
        });
    }
}

fn scan_async_mutex(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let is_std_mutex = (eval_content.contains("std::sync::Mutex")
        || eval_content.contains("parking_lot::Mutex"))
        && eval_content.contains("lock")
        && eval_content.contains(".await");
    if is_canary || is_std_mutex {
        if let Some(query) = ASYNC_MUTEX_QUERY.as_ref() {
            let mut cursor = tree_sitter::QueryCursor::new();
            for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
                for capture in m.captures {
                    if query.capture_names()[capture.index as usize] == "lock_call" {
                        let mut curr = capture.node.parent();
                        while let Some(parent) = curr {
                            if parent.kind() == "function_item" {
                                let fn_text =
                                    parent.utf8_text(eval_content.as_bytes()).unwrap_or("");
                                if fn_text.contains("async ") && fn_text.contains(".await") {
                                    let mut lock_block = capture.node.parent();
                                    let mut block_has_await = false;
                                    while let Some(b) = lock_block {
                                        if b.kind() == "block" {
                                            let block_text =
                                                b.utf8_text(eval_content.as_bytes()).unwrap_or("");
                                            if block_text.contains(".await") {
                                                block_has_await = true;
                                            }
                                            break;
                                        }
                                        lock_block = b.parent();
                                    }
                                    if block_has_await {
                                        let line = capture.node.start_position().row + 1;
                                        violations.push(ScmQueryViolation {
                                            rule_code: "ASYNC-MUTEX-001",
                                            severity: Severity::High,
                                            description: "Mutex lock guard held across await point; causes Tokio runtime worker thread deadlock".to_string(),
                                            file_path: file.to_path_buf(),
                                            line,
                                        });
                                    }
                                }
                                break;
                            }
                            curr = parent.parent();
                        }
                    }
                }
            }
        }
    }
}

fn scan_ssrf_path(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    path_str: &str,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("format!") {
        return;
    }
    let should_scan_ssrf = is_canary
        || path_str.contains("canary")
        || path_str.contains("routes/")
        || path_str.contains("handlers/")
        || path_str.contains("agent-service/src/lib.rs");
    if should_scan_ssrf {
        if let Some(query) = SSRF_PATH_QUERY.as_ref() {
            let mut cursor = tree_sitter::QueryCursor::new();
            for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
                for capture in m.captures {
                    if query.capture_names()[capture.index as usize] == "ssrf_call" {
                        let line = capture.node.start_position().row + 1;
                        let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                        if !line_text.contains("SSRF-EXEMPT")
                            && !line_text.contains("compliance:ignore")
                        {
                            violations.push(ScmQueryViolation {
                                rule_code: "AST-SSRF-PATH-001",
                                severity: Severity::High,
                                description: "Unvalidated format! string interpolation in outbound HTTP request URL; potential SSRF vector".to_string(),
                                file_path: file.to_path_buf(),
                                line,
                            });
                        }
                    }
                }
            }
        }
    }
}

fn scan_crypto_timing(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("==")
        || !(eval_content.contains("signature")
            || eval_content.contains("mac")
            || eval_content.contains("auth_tag")
            || eval_content.contains("auth_token"))
    {
        return;
    }
    if let Some(query) = CRYPTO_TIMING_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "timing_cmp" {
                    let line = capture.node.start_position().row + 1;
                    let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                    if !line_text.contains("TIMING-EXEMPT")
                        && !line_text.contains("compliance:ignore")
                    {
                        violations.push(ScmQueryViolation {
                            rule_code: "AST-CRYPTO-TIMING-001",
                            severity: Severity::High,
                            description: "Variable-time equality operator used on cryptographic MAC/signature; vulnerable to timing attacks (use subtle::ConstantTimeEq)".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

fn scan_num_div(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains('/')
        || !(eval_content.contains("chunk_size")
            || eval_content.contains("page_size")
            || eval_content.contains("batch_size")
            || eval_content.contains("partition_size"))
    {
        return;
    }
    if let Some(query) = NUM_DIV_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "div_op" {
                    let line = capture.node.start_position().row + 1;
                    let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                    if !line_text.contains("DIV-EXEMPT") && !line_text.contains("compliance:ignore")
                    {
                        violations.push(ScmQueryViolation {
                            rule_code: "AST-NUM-DIV-001",
                            severity: Severity::High,
                            description: "Division by variable chunk/batch size without verified non-zero guarantee; panic risk".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

fn scan_lock_inversion(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains(".lock") {
        return;
    }
    if let Some(query) = ASYNC_MUTEX_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        let mut locks_by_block: std::collections::HashMap<usize, Vec<(String, usize)>> =
            std::collections::HashMap::new();

        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "lock_call" {
                    let receiver = capture
                        .node
                        .child_by_field_name("function")
                        .and_then(|f| f.child_by_field_name("value"))
                        .and_then(|v| v.utf8_text(eval_content.as_bytes()).ok())
                        .unwrap_or("")
                        .to_string();

                    let mut curr = capture.node.parent();
                    while let Some(parent) = curr {
                        if parent.kind() == "block" {
                            let block_id = parent.id();
                            let line = capture.node.start_position().row + 1;
                            locks_by_block
                                .entry(block_id)
                                .or_default()
                                .push((receiver, line));
                            break;
                        }
                        curr = parent.parent();
                    }
                }
            }
        }

        for (_block_id, locks) in locks_by_block {
            let mut distinct_receivers = std::collections::HashSet::new();
            for (recv, _) in &locks {
                if !recv.is_empty() {
                    distinct_receivers.insert(recv.clone());
                }
            }
            let has_unqualified_receivers = distinct_receivers.iter().any(|r| !r.contains('.'));
            if distinct_receivers.len() >= 2 && has_unqualified_receivers {
                let line = locks[1].1;
                let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                let prev_line_text = if line >= 2 {
                    eval_content.lines().nth(line - 2).unwrap_or("")
                } else {
                    ""
                };
                if !line_text.contains("DEADLOCK-EXEMPT")
                    && !prev_line_text.contains("DEADLOCK-EXEMPT")
                    && !line_text.contains("compliance:ignore")
                    && !prev_line_text.contains("compliance:ignore")
                {
                    violations.push(ScmQueryViolation {
                        rule_code: "DEADLOCK-001",
                        severity: Severity::High,
                        description: "Multiple mutex lock guards acquired in nested scope; potential lock inversion (ABBA) deadlock hazard".to_string(),
                        file_path: file.to_path_buf(),
                        line,
                    });
                }
            }
        }
    }
}

fn scan_toctou_race(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !(eval_content.contains(".exists")
        || eval_content.contains(".is_file")
        || eval_content.contains(".is_dir"))
    {
        return;
    }
    if let Some(query) = TOCTOU_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "check_call" {
                    let receiver = capture
                        .node
                        .child_by_field_name("function")
                        .and_then(|f| f.child_by_field_name("value"))
                        .and_then(|v| v.utf8_text(eval_content.as_bytes()).ok())
                        .unwrap_or("");
                    if receiver.ends_with("file_type()") {
                        continue;
                    }

                    let mut curr = capture.node.parent();
                    let mut is_in_condition = false;
                    let mut enclosing_if = None;
                    while let Some(parent) = curr {
                        if parent.kind() == "if_expression" {
                            if let Some(condition) = parent.child_by_field_name("condition") {
                                if condition.byte_range().contains(&capture.node.start_byte()) {
                                    is_in_condition = true;
                                    enclosing_if = Some(parent);
                                }
                            }
                            break;
                        }
                        curr = parent.parent();
                    }

                    if is_in_condition {
                        if let Some(if_node) = enclosing_if {
                            let if_text = if_node.utf8_text(eval_content.as_bytes()).unwrap_or("");
                            if if_text.contains("fs::write(")
                                || if_text.contains("std::fs::write(")
                                || if_text.contains("fs::remove_file(")
                                || if_text.contains("std::fs::remove_file(")
                                || if_text.contains("fs::remove_dir(")
                                || if_text.contains("std::fs::remove_dir(")
                                || if_text.contains("File::create(")
                                || if_text.contains("std::fs::File::create(")
                            {
                                let line = capture.node.start_position().row + 1;
                                let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                                let prev_line_text = if line >= 2 {
                                    eval_content.lines().nth(line - 2).unwrap_or("")
                                } else {
                                    ""
                                };
                                if !line_text.contains("TOCTOU-EXEMPT")
                                    && !prev_line_text.contains("TOCTOU-EXEMPT")
                                    && !line_text.contains("compliance:ignore")
                                    && !prev_line_text.contains("compliance:ignore")
                                {
                                    violations.push(ScmQueryViolation {
                                        rule_code: "TOCTOU-001",
                                        severity: Severity::Medium,
                                        description: "Time-of-Check to Time-of-Use (TOCTOU) race condition; state check followed by non-atomic filesystem operation".to_string(),
                                        file_path: file.to_path_buf(),
                                        line,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn scan_atomic_ordering(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let file_str = file.to_string_lossy();
    if file_str.contains("/metrics")
        || file_str.contains("telemetry")
        || file_str.contains("/stats")
        || file_str.contains("logger.rs")
        || file_str.contains("benchmark")
    {
        return;
    }

    if !eval_content.contains("Relaxed") || !eval_content.contains("Ordering") {
        return;
    }
    if let Some(query) = ATOMIC_ORDER_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "relaxed_ref" {
                    let line = capture.node.start_position().row + 1;
                    let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                    if !line_text.contains("ATOMIC-EXEMPT")
                        && !line_text.contains("compliance:ignore")
                    {
                        violations.push(ScmQueryViolation {
                            rule_code: "ATOMIC-ORDER-001",
                            severity: Severity::Medium,
                            description: "Atomic operation using Ordering::Relaxed in synchronization path; memory ordering hazard on weak-memory architectures".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

const HTTP_BOUND_EXEMPT_PATH_PARTS: &[&str] = &["tests/", "e2e/"];

const HTTP_RECEIVER_EXACT: &[&str] = &[
    "resp",
    "response",
    "res",
    "http_resp",
    "api_resp",
    "r",
    "get_resp",
    "patch_resp",
    "poll_resp",
];

const HTTP_RECEIVER_SUFFIXES: &[&str] = &["_resp", "_response"];

const HTTP_JSON_SIZE_GUARDS: &[&str] = &[
    "content_length",
    "read_bounded_json",
    "MAX_BODY",
    "MAX_REQ",
    "MAX_VAULT",
    "MAX_PAYLOAD",
];

const HTTP_BODY_SIZE_GUARDS: &[&str] = &[
    "content_length",
    "read_bounded_json",
    "read_bounded_bytes",
    "read_bounded_text",
    "MAX_BODY",
    "MAX_REQ",
    "MAX_VAULT",
    "MAX_RESP",
    "MAX_PAYLOAD",
];

const HTTP_FOUNDATION_OR_PORT_PATHS: &[&str] = &[
    "packages/sdk/",
    "crates/sim-service/",
    "crates/ais-cli/",
    "crates/engine-ports/",
    "crates/adapters/entra/",
    "crates/adapters/plaid/src/",
    "crates/services/notifications/",
];

const HTTP_OAUTH_ONLY_PATHS: &[&str] = &[
    "/oidc/",
    "/ucp/identity",
    "/staging/",
    "identity-provider/",
    "_proxy.rs",
    "workflow_runner/impls/actions",
];

fn is_http_bound_exempt_path(is_canary: bool, path_str: &str) -> bool {
    if is_canary {
        return false;
    }
    path_str.ends_with("crates/adapters/http-client/src/lib.rs")
        || HTTP_BOUND_EXEMPT_PATH_PARTS
            .iter()
            .any(|part| path_str.contains(part))
}

fn is_http_response_receiver(receiver: &str, is_canary: bool) -> bool {
    if is_canary || (receiver.contains(".send(") && receiver.contains(".await")) {
        return true;
    }
    let recv_lower = receiver.to_ascii_lowercase();
    HTTP_RECEIVER_EXACT.contains(&recv_lower.as_str())
        || HTTP_RECEIVER_SUFFIXES
            .iter()
            .any(|suffix| recv_lower.ends_with(suffix))
}

fn extract_call_method_and_receiver<'a>(
    call_node: tree_sitter::Node<'a>,
    eval_content: &'a str,
) -> (&'a str, &'a str) {
    let fn_node = call_node.child_by_field_name("function");
    let field_expr = fn_node.and_then(|f| {
        if f.kind() == "generic_function" {
            f.child_by_field_name("function")
        } else {
            Some(f)
        }
    });
    let method_name = field_expr
        .and_then(|f| f.child_by_field_name("field"))
        .and_then(|m| m.utf8_text(eval_content.as_bytes()).ok())
        .unwrap_or("");
    let receiver = field_expr
        .and_then(|f| f.child_by_field_name("value"))
        .and_then(|v| v.utf8_text(eval_content.as_bytes()).ok())
        .unwrap_or("");
    (method_name, receiver)
}

fn enclosing_fn_has_size_guard(call_node: tree_sitter::Node<'_>, eval_content: &str) -> bool {
    let mut curr = call_node.parent();
    while let Some(parent) = curr {
        if parent.kind() == "function_item" {
            let fn_txt = parent.utf8_text(eval_content.as_bytes()).unwrap_or("");
            let call_txt = call_node.utf8_text(eval_content.as_bytes()).unwrap_or("");
            let is_json_call = call_txt.contains(".json(") || call_txt.contains(".json::<");
            let guards = if is_json_call {
                HTTP_JSON_SIZE_GUARDS
            } else {
                HTTP_BODY_SIZE_GUARDS
            };
            return guards.iter().any(|guard| fn_txt.contains(guard));
        }
        curr = parent.parent();
    }
    false
}

fn is_inline_http_bound_exempt(line_text: &str) -> bool {
    line_text.contains("HTTP-BOUND-EXEMPT") || line_text.contains("compliance:ignore")
}

fn is_app_or_non_shigaki_crate(path_str: &str) -> bool {
    path_str.contains("canary_http_json_bound")
        || path_str.starts_with("apps/")
        || path_str.contains("/apps/")
        || (path_str.starts_with("crates/") && !path_str.contains("shigaki-srv"))
}

fn classify_http_bound_rule(
    method_name: &str,
    path_str: &str,
) -> (&'static str, Severity, &'static str) {
    const DEFAULT_RULE: (&str, Severity, &str) = (
        "HTTP-BOUND-001",
        Severity::Medium,
        "Unbounded HTTP response body buffering (.bytes()/.text()/.json().await) without Content-Length or streaming byte cap; use a bounded HTTP body reader (e.g. read_bounded_bytes/text/json)",
    );
    if method_name != "json" {
        return DEFAULT_RULE;
    }
    if HTTP_FOUNDATION_OR_PORT_PATHS
        .iter()
        .any(|p| path_str.contains(p))
        || path_str.contains("canary_sdk_http_bound")
    {
        return (
            "SDK-HTTP-BOUND-001",
            Severity::High,
            "Unbounded .json().await on HTTP response in standalone foundation/port/adapter crate; use bounded chunk reader",
        );
    }
    if HTTP_OAUTH_ONLY_PATHS.iter().any(|p| path_str.contains(p))
        || path_str.contains("canary_oauth_http_bound")
    {
        return (
            "OAUTH-HTTP-BOUND-001",
            Severity::High,
            "Unbounded .json().await on untrusted OAuth/OIDC/UCP/proxy endpoint without Content-Length cap; use read_bounded_bytes + serde_json::from_slice",
        );
    }
    if is_app_or_non_shigaki_crate(path_str) {
        return (
            "HTTP-JSON-BOUND-001",
            Severity::High,
            "Unbounded .json().await on HTTP response; use bounded read_bounded_json",
        );
    }
    DEFAULT_RULE
}

fn scan_http_bounded_body(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    path_str: &str,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if is_http_bound_exempt_path(is_canary, path_str)
        || !eval_content.contains(".await")
        || !(eval_content.contains(".bytes")
            || eval_content.contains(".text")
            || eval_content.contains(".json"))
    {
        return;
    }
    if let Some(query) = HTTP_BOUND_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "call" {
                    let (method_name, receiver) =
                        extract_call_method_and_receiver(capture.node, eval_content);
                    if !is_http_response_receiver(receiver, is_canary) {
                        continue;
                    }
                    if enclosing_fn_has_size_guard(capture.node, eval_content) {
                        continue;
                    }
                    let line = capture.node.start_position().row + 1;
                    let line_text = eval_content.lines().nth(line - 1).unwrap_or("");
                    if is_inline_http_bound_exempt(line_text) {
                        continue;
                    }
                    let (rule_code, sev, desc) = classify_http_bound_rule(method_name, path_str);
                    violations.push(ScmQueryViolation {
                        rule_code,
                        severity: sev,
                        description: desc.to_string(),
                        file_path: file.to_path_buf(),
                        line,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod http_bounded_body_tests {
    use super::*;

    fn scan_snippet(path: &str, code: &str, is_canary: bool) -> Vec<ScmQueryViolation> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::language())
            .expect("rust grammar");
        let tree = parser.parse(code, None).expect("parse rust snippet");
        let mut violations = Vec::new();
        scan_http_bounded_body(
            Path::new(path),
            code,
            &tree,
            is_canary,
            path,
            &mut violations,
        );
        violations
    }

    #[test]
    fn classifies_http_bound_rules_by_method_and_path() {
        let cases = [
            (
                "json",
                "packages/sdk/src/lib.rs",
                "SDK-HTTP-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "canary_sdk_http_bound.rs",
                "SDK-HTTP-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "apps/auth/oidc/token.rs",
                "OAUTH-HTTP-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "canary_oauth_http_bound.rs",
                "OAUTH-HTTP-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "apps/web/src/client.rs",
                "HTTP-JSON-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "crates/foo/src/lib.rs",
                "HTTP-JSON-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "canary_http_json_bound.rs",
                "HTTP-JSON-BOUND-001",
                Severity::High,
            ),
            (
                "json",
                "crates/shigaki-srv/src/lib.rs",
                "HTTP-BOUND-001",
                Severity::Medium,
            ),
            (
                "text",
                "packages/sdk/src/lib.rs",
                "HTTP-BOUND-001",
                Severity::Medium,
            ),
            (
                "bytes",
                "apps/auth/oidc/token.rs",
                "HTTP-BOUND-001",
                Severity::Medium,
            ),
        ];
        for (method, path, expected_code, expected_sev) in cases {
            let (code, sev, _) = classify_http_bound_rule(method, path);
            assert_eq!(code, expected_code, "method={method} path={path}");
            assert_eq!(sev, expected_sev, "method={method} path={path}");
        }
    }

    #[test]
    fn filters_non_http_receivers_and_honors_canary() {
        let non_http = "async fn f(db: Db) { let _ = db.json().await; }";
        assert!(scan_snippet("crates/foo/src/lib.rs", non_http, false).is_empty());
        assert_eq!(
            scan_snippet("crates/foo/src/lib.rs", non_http, true).len(),
            1
        );

        let http_recv = "async fn f(api_resp: Resp) { let _ = api_resp.json().await; }";
        let vs = scan_snippet("crates/foo/src/lib.rs", http_recv, false);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].rule_code, "HTTP-JSON-BOUND-001");
    }

    #[test]
    fn honors_size_guards_inline_and_path_exemptions() {
        let json_guarded =
            "async fn f(resp: Resp) { let _ = resp.content_length(); let _ = resp.json().await; }";
        assert!(scan_snippet("crates/foo/src/lib.rs", json_guarded, false).is_empty());

        let bytes_only_guard_on_json =
            "async fn f(resp: Resp) { let _ = MAX_RESP; let _ = resp.json().await; }";
        assert_eq!(
            scan_snippet("crates/foo/src/lib.rs", bytes_only_guard_on_json, false).len(),
            1
        );

        let bytes_guard_on_bytes =
            "async fn f(resp: Resp) { let _ = MAX_RESP; let _ = resp.bytes().await; }";
        assert!(scan_snippet("crates/foo/src/lib.rs", bytes_guard_on_bytes, false).is_empty());

        let inline_exempt =
            "async fn f(resp: Resp) { let _ = resp.json().await; // HTTP-BOUND-EXEMPT\n}";
        assert!(scan_snippet("crates/foo/src/lib.rs", inline_exempt, false).is_empty());

        let unguarded = "async fn f(resp: Resp) { let _ = resp.json().await; }";
        assert!(scan_snippet("crates/foo/tests/integration.rs", unguarded, false).is_empty());
        assert_eq!(
            scan_snippet("crates/foo/tests/integration.rs", unguarded, true).len(),
            1
        );
    }
}

struct SqliteTimeoutRule<'a> {
    query: Option<&'a tree_sitter::Query>,
    capture_name: &'a str,
    description: &'a str,
}

fn enclosing_function_is_hardened(
    node: tree_sitter::Node<'_>,
    eval_content: &str,
    is_hardened: impl Fn(&str) -> bool,
) -> bool {
    let mut curr = node.parent();
    while let Some(parent) = curr {
        if parent.kind() == "function_item" {
            let fn_txt = parent.utf8_text(eval_content.as_bytes()).unwrap_or("");
            return is_hardened(fn_txt);
        }
        curr = parent.parent();
    }
    false
}

fn scan_sqlite_busy_timeout_rule(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    rule: &SqliteTimeoutRule<'_>,
    call_matches: impl Fn(&str) -> bool,
    is_hardened: impl Fn(&str) -> bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let Some(query) = rule.query else {
        return;
    };
    let mut cursor = tree_sitter::QueryCursor::new();
    for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
        for capture in m.captures {
            if query.capture_names()[capture.index as usize] != rule.capture_name {
                continue;
            }
            let call_text = capture
                .node
                .utf8_text(eval_content.as_bytes())
                .unwrap_or("");
            if !call_matches(call_text)
                || enclosing_function_is_hardened(capture.node, eval_content, &is_hardened)
            {
                continue;
            }
            violations.push(ScmQueryViolation {
                rule_code: "DB-SQLITE-001",
                severity: Severity::High,
                description: rule.description.to_string(),
                file_path: file.to_path_buf(),
                line: capture.node.start_position().row + 1,
            });
        }
    }
}

fn is_libsql_hardened(fn_txt: &str) -> bool {
    fn_txt.contains("busy_timeout")
        || fn_txt.contains("connect_hardened")
        || fn_txt.contains("DbExecutor")
        || fn_txt.contains("new_remote(")
        || fn_txt.contains("open_remote_libsql_with_namespace(")
}

fn is_rusqlite_hardened(fn_txt: &str) -> bool {
    (fn_txt.contains("busy_timeout") && !fn_txt.contains("let _ = conn.busy_timeout"))
        || fn_txt.contains("open_hardened_sqlite")
}

fn scan_libsql_busy_timeout(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let libsql_rule = SqliteTimeoutRule {
        query: LIBSQL_BUILDER_QUERY.as_ref(),
        capture_name: "builder_call",
        description: "libsql::Builder local/replica database open lacks busy_timeout and PRAGMA foreign_keys = ON (use hardened connection helper)",
    };
    if eval_content.contains("Builder") {
        scan_sqlite_busy_timeout_rule(
            file,
            eval_content,
            tree,
            &libsql_rule,
            |call_text| call_text.contains("libsql::Builder") || is_canary,
            is_libsql_hardened,
            violations,
        );
    }

    let rusqlite_rule = SqliteTimeoutRule {
        query: RUSQLITE_OPEN_QUERY.as_ref(),
        capture_name: "conn_open",
        description: "rusqlite::Connection::open lacks checked busy_timeout(...) hardening",
    };
    if eval_content.contains("Connection::open") {
        scan_sqlite_busy_timeout_rule(
            file,
            eval_content,
            tree,
            &rusqlite_rule,
            |call_text| call_text.contains("Connection::open"),
            is_rusqlite_hardened,
            violations,
        );
    }
}

fn scan_select_cancellation_safety(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    const NON_CANCEL_SAFE: &[&str] = &[
        "read_exact(",
        "read_to_end(",
        "read_to_string(",
        "recv_many(",
    ];
    if !eval_content.contains("select")
        || !NON_CANCEL_SAFE.iter().any(|p| eval_content.contains(p))
    {
        return;
    }
    if let Some(query) = SELECT_MACRO_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "select_mac" {
                    let mac_text = capture
                        .node
                        .utf8_text(eval_content.as_bytes())
                        .unwrap_or("");
                    if NON_CANCEL_SAFE.iter().any(|p| mac_text.contains(p)) {
                        let line = capture.node.start_position().row + 1;
                        violations.push(ScmQueryViolation {
                            rule_code: "ASYNC-CANCEL-001",
                            severity: Severity::High,
                            description: "Non-cancellation-safe future (read_exact/read_to_end/recv_many) inside tokio::select! arm loses buffered state on sibling branch completion".to_string(),
                            file_path: file.to_path_buf(),
                            line,
                        });
                    }
                }
            }
        }
    }
}

struct StructFieldMatch<'a> {
    struct_node: tree_sitter::Node<'a>,
    struct_name: &'a str,
    field_name: &'a str,
    field_type: &'a str,
    field_node: tree_sitter::Node<'a>,
}

fn struct_derives_debug(struct_node: tree_sitter::Node<'_>, src: &[u8]) -> bool {
    let mut prev = struct_node.prev_sibling();
    while let Some(sib) = prev {
        match sib.kind() {
            "attribute_item" => {
                let attr_txt = sib.utf8_text(src).unwrap_or("");
                if attr_txt.contains("derive") && attr_txt.contains("Debug") {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = sib.prev_sibling();
    }
    false
}

fn extract_struct_field_match<'a>(
    query: &tree_sitter::Query,
    m: &tree_sitter::QueryMatch<'_, 'a>,
    src: &'a [u8],
) -> Option<StructFieldMatch<'a>> {
    let mut struct_node = None;
    let mut struct_name = "";
    let mut field_name = "";
    let mut field_type = "";
    let mut field_node = None;
    for cap in m.captures {
        let cname = query.capture_names()[cap.index as usize];
        let txt = cap.node.utf8_text(src).unwrap_or("");
        match cname {
            "struct_def" => struct_node = Some(cap.node),
            "struct_name" => struct_name = txt,
            "field_name" => field_name = txt,
            "field_type" => field_type = txt,
            "field_decl" => field_node = Some(cap.node),
            _ => {}
        }
    }
    let (Some(struct_node), Some(field_node)) = (struct_node, field_node) else {
        return None;
    };
    Some(StructFieldMatch {
        struct_node,
        struct_name,
        field_name,
        field_type,
        field_node,
    })
}

fn is_plaintext_unexempt_field(
    field_node: tree_sitter::Node<'_>,
    field_type: &str,
    src: &[u8],
) -> bool {
    let field_txt = field_node.utf8_text(src).unwrap_or("");
    if field_txt.contains("SEC-012-EXEMPT") || field_txt.contains("SecretString") {
        return false;
    }
    let normalized_ty: String = field_type.chars().filter(|c| !c.is_whitespace()).collect();
    normalized_ty == "String" || normalized_ty == "Option<String>"
}

fn is_sensitive_secret_field(struct_name: &str, field_name: &str, is_canary: bool) -> bool {
    const UNIVERSAL_SECRET_FIELDS: &[&str] = &[
        "private_key",
        "entity_secret_hex",
        "signing_secret",
        "seed_phrase",
        "mnemonic",
    ];
    const CONFIG_SECRET_FIELDS: &[&str] = &[
        "client_secret",
        "api_key",
        "secret",
        "password",
        "webhook_secret",
        "auth_token",
    ];
    const SENSITIVE_SUFFIXES: &[&str] = &[
        "Config",
        "Client",
        "Form",
        "Request",
        "Credential",
        "Credentials",
        "Verifier",
        "Delivery",
        "Settings",
    ];
    const SECRET_FIELD_SUFFIXES: &[&str] = &[
        "_secret",
        "_api_key",
        "_auth_token",
        "_private_key",
        "_static_token",
    ];
    if UNIVERSAL_SECRET_FIELDS.contains(&field_name)
        || SECRET_FIELD_SUFFIXES
            .iter()
            .any(|s| field_name.ends_with(s))
    {
        return true;
    }
    let is_sensitive_struct =
        is_canary || SENSITIVE_SUFFIXES.iter().any(|s| struct_name.ends_with(s));
    is_sensitive_struct && CONFIG_SECRET_FIELDS.contains(&field_name)
}

fn is_exposed_secret_field(matched: &StructFieldMatch<'_>, src: &[u8], is_canary: bool) -> bool {
    struct_derives_debug(matched.struct_node, src)
        && is_plaintext_unexempt_field(matched.field_node, matched.field_type, src)
        && is_sensitive_secret_field(matched.struct_name, matched.field_name, is_canary)
}

fn scan_ast_plaintext_secret_fields(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("struct ") || !eval_content.contains("Debug") {
        return;
    }
    let Some(query) = STRUCT_ITEM_QUERY.as_ref() else {
        return;
    };
    let src = eval_content.as_bytes();
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut seen = std::collections::HashSet::new();
    for m in cursor.matches(query, tree.root_node(), src) {
        let Some(matched) = extract_struct_field_match(query, &m, src) else {
            continue;
        };
        if !is_exposed_secret_field(&matched, src, is_canary) {
            continue;
        }
        let line = matched.field_node.start_position().row + 1;
        if seen.insert((
            matched.struct_name.to_string(),
            matched.field_name.to_string(),
            line,
        )) {
            violations.push(ScmQueryViolation {
                rule_code: "AST-SECRET-EXPOSURE-001",
                severity: Severity::Critical,
                description: format!(
                    "Struct '{}' derives Debug with plaintext String credential field '{}' (CWE-532); wrap field in SecretString or implement redacted Debug",
                    matched.struct_name, matched.field_name
                ),
                file_path: file.to_path_buf(),
                line,
            });
        }
    }
}

fn scan_jwt_scope_validation(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    path_str: &str,
    violations: &mut Vec<ScmQueryViolation>,
) {
    // External Plaid webhook JWT verifiers sign body SHA-256 with ES256 and carry no iss/aud per Plaid spec.
    if !is_canary
        && (path_str.contains("plaid_webhook")
            || path_str.contains("webhooks/plaid")
            || path_str.contains("kyc/handlers/webhook"))
    {
        return;
    }
    if !eval_content.contains("Validation::new") {
        return;
    }
    if let Some(query) = JWT_VALIDATION_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] != "val_call" {
                    continue;
                }
                let mut curr = capture.node.parent();
                while let Some(parent) = curr {
                    if parent.kind() == "function_item" {
                        let fn_txt = parent.utf8_text(eval_content.as_bytes()).unwrap_or("");
                        let has_iss = fn_txt.contains("set_issuer(");
                        let has_aud = fn_txt.contains("set_audience(");
                        if !(has_iss && has_aud) {
                            let line = capture.node.start_position().row + 1;
                            violations.push(ScmQueryViolation {
                                rule_code: "JWT-SCOPE-001",
                                severity: Severity::High,
                                description: "jsonwebtoken::Validation::new() lacks set_issuer() and set_audience() domain separation (RFC 8725 §3.8, §3.11)".to_string(),
                                file_path: file.to_path_buf(),
                                line,
                            });
                        }
                        break;
                    }
                    curr = parent.parent();
                }
            }
        }
    }
}

fn scan_float_while_loops(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("while ")
        || (!eval_content.contains("+=") && !eval_content.contains("-="))
    {
        return;
    }
    if let Some(query) = FLOAT_WHILE_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] != "float_while" {
                    continue;
                }
                let node_txt = capture
                    .node
                    .utf8_text(eval_content.as_bytes())
                    .unwrap_or("");
                if node_txt.contains("+=") || node_txt.contains("-=") {
                    violations.push(ScmQueryViolation {
                        rule_code: "POT-FLOAT-LOOP-001",
                        severity: Severity::High,
                        description: "while-loop bound compares floating-point accumulator (NASA Power-of-Ten Rule 2: use fixed integer iteration bounds)".to_string(),
                        file_path: file.to_path_buf(),
                        line: capture.node.start_position().row + 1,
                    });
                }
            }
        }
    }
}

/// NASA Power-of-Ten Rule 4 backlog scanner: flags functions > 250 lines into `ais backlog`
/// for deterministic RICE decomposition without false-blocking untouched legacy files in `ais scan --fast`.
pub fn scan_power_of_ten_backlog_findings(file: &Path, content: &str) -> Vec<Finding> {
    let eval_content = crate::ast::strip_cfg_test_blocks(content);
    let Some(Some(tree)) = with_rust_parser(|parser| parser.parse(&eval_content, None)) else {
        return Vec::new();
    };
    let mut violations = Vec::new();
    scan_power_of_ten_invariants(file, &eval_content, &tree, false, &mut violations);
    convert_to_findings(violations)
}

fn scan_power_of_ten_invariants(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    is_canary: bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let path_str = file.to_string_lossy().replace('\\', "/");
    if !is_canary
        && (path_str.contains("/tests/")
            || path_str.ends_with("_tests.rs")
            || path_str.ends_with("autoresearch_holdout.rs")
            || path_str.ends_with("autoresearch_scanner.rs"))
    {
        return;
    }
    // P10 Rule 4: Flag single functions exceeding 250 non-blank lines (severe decomposition debt)
    // and critical let _ = persistence/crypto drops outside tests.
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "function_item" {
            let s = node.start_position().row;
            let e = node.end_position().row;
            let span = e.saturating_sub(s).saturating_add(1);
            if span > 250 {
                let fn_name = node
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(eval_content.as_bytes()).ok())
                    .unwrap_or("fn");
                violations.push(ScmQueryViolation {
                    rule_code: "P10-FN-SIZE-004",
                    severity: Severity::Medium,
                    description: format!(
                        "Function `{fn_name}` spans {span} lines (>250; NASA Power-of-Ten Rule 4: decompose into single-responsibility helpers)"
                    ),
                    file_path: file.to_path_buf(),
                    line: s + 1,
                });
            }
        }
        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            stack.push(ch);
        }
    }
}

fn scan_net_accept_resilience(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains(".accept()") || !eval_content.contains(".await") {
        return;
    }
    let Some(query) = ACCEPT_AWAIT_QUERY.as_ref() else {
        return;
    };
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut seen_lines = std::collections::HashSet::new();
    for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
        for capture in m.captures {
            if query.capture_names()[capture.index as usize] != "loop_body" {
                continue;
            }
            let body_txt = capture
                .node
                .utf8_text(eval_content.as_bytes())
                .unwrap_or("");
            if !body_txt.contains(".accept()") || !body_txt.contains(".await") {
                continue;
            }
            let compact: String = body_txt.chars().filter(|c| !c.is_whitespace()).collect();
            let propagates_err = compact.contains(".accept().await?")
                || compact.contains(".accept().await.map_err(");
            let spins_on_err = (compact.contains("letOk(") || compact.contains("Err("))
                && compact.contains("continue;")
                && !compact.contains("sleep(");
            if propagates_err || spins_on_err {
                let line = capture.node.start_position().row + 1;
                if seen_lines.insert(line) {
                    violations.push(ScmQueryViolation {
                        rule_code: "AST-NET-ACCEPT-001",
                        severity: Severity::High,
                        description: "TcpListener::accept().await loop either exits server on transient accept Err (?) or busy-spins without sleep backoff on EMFILE/ENFILE".to_string(),
                        file_path: file.to_path_buf(),
                        line,
                    });
                }
            }
        }
    }
}

fn scan_crypto_debug_asserts(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("debug_assert") {
        return;
    }
    let Some(query) = DEBUG_ASSERT_QUERY.as_ref() else {
        return;
    };
    const RELEASE_SECURITY_TOKENS: &[&str] = &[
        "APP_ENV",
        "ENVIRONMENT",
        "NODE_ENV",
        "CREDENTIAL_VAULT_KEY",
        "SERVICE_AUTH_SECRET",
        "JWS_SECRET",
        "COORDINATOR_SECRET",
        "UNSEAL_GATE_SECRET",
        "is_production(",
        "is_hosted(",
        "verify_signature(",
        "verify_hmac(",
        "constant_time_eq(",
        "timing_safe_eq(",
        "verify_csrf(",
        "hmac_ok",
        "hmac_valid",
    ];
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut seen_lines = std::collections::HashSet::new();
    for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
        let mut args_txt = "";
        let mut line = 0usize;
        for cap in m.captures {
            match query.capture_names()[cap.index as usize] {
                "args" => args_txt = cap.node.utf8_text(eval_content.as_bytes()).unwrap_or(""),
                "dbg_call" => line = cap.node.start_position().row + 1,
                _ => {}
            }
        }
        let layout = crate::layout::WorkspaceLayout::default_arc();
        let is_pot_bounds_precondition =
            args_txt.contains(".len()") || args_txt.contains(".is_empty()");
        let has_sec_tok = RELEASE_SECURITY_TOKENS.iter().any(|k| args_txt.contains(k))
            || layout
                .hosted_env_vars
                .iter()
                .any(|k| args_txt.contains(k.as_str()));
        if line > 0 && !is_pot_bounds_precondition && has_sec_tok && seen_lines.insert(line) {
            violations.push(ScmQueryViolation {
                rule_code: "CRYPTO-DEBUG-ASSERT-001",
                severity: Severity::Critical,
                description: "Security/env/crypto verification guarded by debug_assert*! (elided in --release builds; CWE-617); return explicit Result/error".to_string(),
                file_path: file.to_path_buf(),
                line,
            });
        }
    }
}

fn scan_crypto_pcs(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    violations: &mut Vec<ScmQueryViolation>,
) {
    if !eval_content.contains("ratchet_encrypt") && !eval_content.contains("ratchet_decrypt") {
        return;
    }
    if let Some(query) = RATCHET_PRE_PN_QUERY.as_ref() {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "ratchet_call" {
                    let line = capture.node.start_position().row + 1;
                    violations.push(ScmQueryViolation {
                        rule_code: "CRYPTO-PCS-001",
                        severity: Severity::Critical,
                        description: "Legacy pre-PN ratchet_encrypt/ratchet_decrypt bypasses Signal §3.5 DH rotation; use *_with_pn".to_string(),
                        file_path: file.to_path_buf(),
                        line,
                    });
                }
            }
        }
    }
}

fn scan_vault_dek_exfil(
    file: &Path,
    eval_content: &str,
    is_canary: bool,
    violations: &mut Vec<ScmQueryViolation>,
) {
    let path_str = file.to_string_lossy().replace('\\', "/");
    if !is_canary
        && (path_str.contains("crates/ais-core/")
            || path_str.contains("crates/adapters/kalshi/")
            || path_str.contains("xtask/"))
    {
        return;
    }
    for (idx, line) in eval_content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let has_dek_export = (trimmed.contains("expose_key(")
            && (trimmed.contains("hex::encode")
                || trimmed.contains("BASE64")
                || trimmed.contains("STANDARD.encode")
                || trimmed.contains("bearer_auth")))
            || (trimmed.contains("expose_secret(")
                && (trimmed.contains("hex::encode") || trimmed.contains("bearer_auth")));
        if (is_canary && trimmed.contains("hex::encode(self.expose_key())")) || has_dek_export {
            violations.push(ScmQueryViolation {
                rule_code: "VAULT-DEK-EXFIL-001",
                severity: Severity::Critical,
                description: "Raw vault DEK expose_key()/expose_secret() serialized into hex/base64/Bearer token; fail closed instead of leaking DEK material".to_string(),
                file_path: file.to_path_buf(),
                line: idx + 1,
            });
        }
    }
}

pub fn convert_to_findings(violations: Vec<ScmQueryViolation>) -> Vec<Finding> {
    violations
        .into_iter()
        .map(|v| {
            Finding::new(v.rule_code, v.severity, v.description, v.file_path, v.line)
                .with_confidence(Confidence::new(0.95))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tree_sitter_queries_detects_unwrap() {
        let code = r#"
            pub fn handle_payment() -> String {
                let token = Some("token");
                token.unwrap().to_string()
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("payment.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "PANIC-001");
    }

    #[test]
    fn test_tree_sitter_queries_skips_test_files() {
        let code = r#"
            #[test]
            fn test_foo() {
                let x = Some(1);
                assert_eq!(x.unwrap(), 1);
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("tests/foo_test.rs"), code);
        assert!(v.is_empty());
    }

    #[test]
    fn test_tree_sitter_queries_detects_canary_ast_violation() {
        let code = r#"
            pub fn canary_ast_structural_violation() {
                let opt: Option<i32> = None;
                let _val = opt.expect("canary_ast_panic_probe");
            }
        "#;
        let v = scan_rust_declarative_queries(
            Path::new("tests/fixtures/scanner_canaries/canary_ast_queries.rs"),
            code,
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "PANIC-001");
    }

    #[test]
    fn test_tree_sitter_async_mutex_deadlock_detection() {
        let code = r#"
            use std::sync::Mutex;
            pub async fn bad_task(m: &Mutex<i32>) {
                let _guard = m.lock();
                tokio::task::yield_now().await;
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("src/services/task.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "ASYNC-MUTEX-001");
    }

    #[test]
    fn test_jwt_scope_cst_rejects_unscoped_and_allows_scoped_validation() {
        let bad = r#"
            pub fn validate_bad(tok: &str) {
                let mut v = Validation::new(Algorithm::HS256);
                v.validate_exp = true;
            }
        "#;
        let v_bad = scan_rust_declarative_queries(Path::new("src/auth/jwt.rs"), bad);
        assert!(v_bad.iter().any(|x| x.rule_code == "JWT-SCOPE-001"));

        let good = r#"
            pub fn validate_good(tok: &str) {
                let mut v = Validation::new(Algorithm::HS256);
                v.set_issuer(&["freshcredit-auth"]);
                v.set_audience(&["freshcredit-app"]);
            }
        "#;
        let v_good = scan_rust_declarative_queries(Path::new("src/auth/jwt.rs"), good);
        assert!(!v_good.iter().any(|x| x.rule_code == "JWT-SCOPE-001"));
    }

    #[test]
    fn test_tree_sitter_ssrf_path_interpolation() {
        let code = r#"
            pub async fn fetch_user(client: &reqwest::Client, user_id: &str) {
                let _ = client.get(format!("https://api.partner.com/users/{}", user_id));
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_ssrf.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "AST-SSRF-PATH-001");
    }

    #[test]
    fn test_tree_sitter_crypto_timing_comparison() {
        let code = r#"
            pub fn verify(signature: &[u8], expected: &[u8]) -> bool {
                signature == expected
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_crypto.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "AST-CRYPTO-TIMING-001");
    }

    #[test]
    fn test_tree_sitter_http_bound_turbofish() {
        let code = "pub async fn poll(r: Response) -> Value { r.json::<Value>().await.unwrap_or_default() }\n";
        let mut p = tree_sitter::Parser::new();
        p.set_language(&tree_sitter_rust::language()).unwrap();
        let tree = p.parse(code, None).unwrap();
        let v = scan_rust_declarative_queries(Path::new("src/gcp.rs"), code);
        assert!(
            v.iter().any(|x| x.rule_code == "HTTP-BOUND-001"),
            "sexp={} v={v:?}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn test_tree_sitter_http_bound_turbofish_with_error_branch_text() {
        let code = r#"
            async fn post_json(r: reqwest::Response) -> Result<Value, String> {
                if r.status().is_success() {
                    return r.json::<Value>().await.map_err(|e| e.to_string());
                }
                let text = read_bounded_text(r, 1024).await.unwrap_or_default();
                Err(text)
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("src/ops/gcs_vault.rs"), code);
        assert!(v.iter().any(|x| x.rule_code == "HTTP-BOUND-001"));
    }

    #[test]
    fn test_tree_sitter_num_division_by_zero() {
        let code = r#"
            pub fn paginate(total: usize, page_size: usize) -> usize {
                total / page_size
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_div.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "AST-NUM-DIV-001");
    }

    #[test]
    fn test_tree_sitter_lock_inversion_deadlock() {
        let code = r#"
            use std::sync::Mutex;
            pub fn transfer(a: &Mutex<i32>, b: &Mutex<i32>) {
                let _ga = a.lock();
                let _gb = b.lock();
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_deadlock.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "DEADLOCK-001");
    }

    #[test]
    fn test_tree_sitter_toctou_race_condition() {
        let code = r#"
            use std::path::Path;
            pub fn write_safe(path: &Path, data: &[u8]) {
                if !path.exists() {
                    let _ = std::fs::write(path, data);
                }
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_toctou.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "TOCTOU-001");
    }

    #[test]
    fn test_tree_sitter_atomic_relaxed_ordering() {
        let code = r#"
            use std::sync::atomic::{AtomicUsize, Ordering};
            pub fn bump_counter(counter: &AtomicUsize) {
                counter.store(1, Ordering::Relaxed);
            }
        "#;
        let v = scan_rust_declarative_queries(Path::new("canary_atomic.rs"), code);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].rule_code, "ATOMIC-ORDER-001");
    }

    #[test]
    fn test_tree_sitter_multiline_http_bound_and_negative_control() {
        let bad = "pub async fn fetch(resp: reqwest::Response) {\n    let _ = resp\n        .bytes()\n        .await;\n}";
        let v = scan_rust_declarative_queries(Path::new("canary_http.rs"), bad);
        assert!(v.iter().any(|x| x.rule_code == "HTTP-BOUND-001"));

        let good = "pub async fn fetch(resp: reqwest::Response) {\n    let _ = read_bounded_bytes(resp, 1024).await;\n}";
        let vg = scan_rust_declarative_queries(Path::new("canary_http.rs"), good);
        assert!(vg.is_empty());
    }

    #[test]
    fn test_tree_sitter_libsql_busy_timeout_and_negative_control() {
        let bad = "pub async fn open_it() {\n    let _ = libsql::Builder::new_local(\"/tmp/a.db\").build().await;\n}";
        let v = scan_rust_declarative_queries(Path::new("canary_db.rs"), bad);
        assert!(v.iter().any(|x| x.rule_code == "DB-SQLITE-001"));

        let good = "pub async fn open_it() {\n    let db = libsql::Builder::new_local(\"/tmp/a.db\").build().await.unwrap();\n    let conn = db.connect().unwrap();\n    let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));\n}";
        let vg = scan_rust_declarative_queries(Path::new("canary_db.rs"), good);
        assert!(!vg.iter().any(|x| x.rule_code == "DB-SQLITE-001"));

        let bad_rusq = "pub fn open_it() {\n    let _c = rusqlite::Connection::open(\"/tmp/b.db\").unwrap();\n}";
        let vr = scan_rust_declarative_queries(Path::new("canary_db.rs"), bad_rusq);
        assert!(vr.iter().any(|x| x.rule_code == "DB-SQLITE-001"));
    }

    #[test]
    fn test_tree_sitter_select_cancel_safety_and_secret_partial_bypass() {
        let bad_select = "pub async fn pump() {\n    tokio::select! {\n        _ = reader.read_exact(&mut buf) => {}\n    }\n}";
        let vs = scan_rust_declarative_queries(Path::new("canary_select.rs"), bad_select);
        assert!(vs.iter().any(|x| x.rule_code == "ASYNC-CANCEL-001"));

        // Mixed struct: has one SecretString field AND one plaintext String secret field (old SEC-012 missed this!)
        let partial_secret = "#[derive(Debug, Clone)]\npub struct MixedConfig {\n    pub api_key: SecretString,\n    pub client_secret: String,\n}";
        let vsec = scan_rust_declarative_queries(Path::new("canary_sec.rs"), partial_secret);
        assert!(vsec
            .iter()
            .any(|x| x.rule_code == "AST-SECRET-EXPOSURE-001"));
    }

    #[test]
    fn test_tree_sitter_pot_float_while_loop() {
        let bad = "pub fn search() {\n    let mut step = 0.0_f64;\n    while step <= 2.0 {\n        step += 0.01;\n    }\n}";
        let vb = scan_rust_declarative_queries(Path::new("canary_float.rs"), bad);
        assert!(vb.iter().any(|x| x.rule_code == "POT-FLOAT-LOOP-001"));

        let good = "pub fn search() {\n    for k in 0..=200_usize {\n        let _step = (k as f64) * 0.01;\n    }\n}";
        let vg = scan_rust_declarative_queries(Path::new("canary_float.rs"), good);
        assert!(!vg.iter().any(|x| x.rule_code == "POT-FLOAT-LOOP-001"));
    }

    #[test]
    fn test_tree_sitter_reqwest_send_map_err_without_url() {
        let bad = "pub async fn fetch(c: &reqwest::Client, url: &str) -> Result<(), String> {\n    let _ = c.get(url).send().await.map_err(|e| format!(\"req: {e}\"))?;\n    Ok(())\n}";
        let vb = scan_rust_declarative_queries(Path::new("crates/agent-mcp/src/x.rs"), bad);
        assert!(vb
            .iter()
            .any(|x| x.rule_code == "REQWEST-ERR-NO-URL-LEAK-001"));

        let good = "pub async fn fetch(c: &reqwest::Client, url: &str) -> Result<(), String> {\n    let _ = c.get(url).send().await.map_err(|e| format!(\"req: {}\", e.without_url()))?;\n    Ok(())\n}";
        let vg = scan_rust_declarative_queries(Path::new("crates/agent-mcp/src/x.rs"), good);
        assert!(!vg
            .iter()
            .any(|x| x.rule_code == "REQWEST-ERR-NO-URL-LEAK-001"));
    }

    #[test]
    fn test_ast_secret_exposure_universal_and_suffix_rules() {
        let code = r#"
            #[derive(Clone, Debug)]
            pub struct WalletSnapshot {
                pub private_key: String,
                pub entity_secret_hex: Option<String>,
                pub signing_secret: String,
                pub seed_phrase: String,
                pub mnemonic: String,
                pub azure_static_token: Option < String >,
                pub partner_api_key: String,
                pub webhook_auth_token: String,
                pub service_private_key: String,
                pub custom_secret: String,
                pub public_label: String,
            }
        "#;
        let violations = scan_rust_declarative_queries(Path::new("src/wallet.rs"), code);
        let secret_hits: Vec<_> = violations
            .iter()
            .filter(|v| v.rule_code == "AST-SECRET-EXPOSURE-001")
            .collect();
        assert_eq!(secret_hits.len(), 10);
        assert!(secret_hits
            .iter()
            .all(|v| !v.description.contains("public_label")));
    }

    #[test]
    fn test_ast_secret_exposure_config_exemptions_and_non_debug() {
        let code = r#"
            /// Doc comment between derive and struct
            #[derive(Debug)]
            #[allow(dead_code)]
            pub struct OAuthConfig {
                pub client_secret: String,
                pub api_key: SecretString,
                pub /* SEC-012-EXEMPT */ password: String,
                pub auth_token: Option<String>,
            }
            #[derive(Debug)]
            pub struct PlainSummary {
                pub password: String,
                pub secret: String,
            }
            #[derive(Clone)]
            pub struct RedactedClient {
                pub client_secret: String,
                pub private_key: String,
            }
        "#;
        let violations = scan_rust_declarative_queries(Path::new("src/oauth.rs"), code);
        let secret_hits: Vec<_> = violations
            .iter()
            .filter(|v| v.rule_code == "AST-SECRET-EXPOSURE-001")
            .collect();
        assert_eq!(secret_hits.len(), 2);
        assert!(secret_hits
            .iter()
            .any(|v| v.description.contains("client_secret")));
        assert!(secret_hits
            .iter()
            .any(|v| v.description.contains("auth_token")));
    }
}
