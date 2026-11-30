//! Per-field Tree-Sitter CST scanner for `SEC-UNIVERSAL-SCRIPT-SAFE-001`
//!
//! Eliminates file-wide `escape_json_str_for_script` self-blinding when an Askama
//! `*Template` struct populates multiple `_json` / `_js` fields and skips escaping one.

use crate::ast_queries::ScmQueryViolation;
use crate::findings::Severity;
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

static TEMPLATE_FIELD_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        [
          (struct_expression
            name: (_) @tname (#match? @tname "Template$")
            body: (field_initializer_list
              (field_initializer
                field: (field_identifier) @fname
                value: (_) @fval) @finit)
          ) @struct_expr
          (struct_expression
            name: (_) @tname (#match? @tname "Template$")
            body: (field_initializer_list
              (shorthand_field_initializer
                (identifier) @fname) @finit)
          ) @struct_expr
        ]
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

static LET_BINDING_QUERY: LazyLock<Option<tree_sitter::Query>> = LazyLock::new(|| {
    let language = tree_sitter_rust::language();
    let scm = r#"
        (let_declaration
          pattern: (identifier) @var_name
          value: (_) @var_val)
    "#;
    tree_sitter::Query::new(&language, scm).ok()
});

fn collect_enclosing_let_bindings(
    node: tree_sitter::Node<'_>,
    src: &str,
) -> HashMap<String, String> {
    let mut bindings = HashMap::new();
    let mut curr = node.parent();
    while let Some(parent) = curr {
        if parent.kind() == "function_item" || parent.kind() == "closure_expression" {
            if let Some(q) = LET_BINDING_QUERY.as_ref() {
                let mut cursor = tree_sitter::QueryCursor::new();
                for m in cursor.matches(q, parent, src.as_bytes()) {
                    let (mut name, mut val) = ("", "");
                    for cap in m.captures {
                        let txt = cap.node.utf8_text(src.as_bytes()).unwrap_or("");
                        match q.capture_names()[cap.index as usize] {
                            "var_name" => name = txt,
                            "var_val" => val = txt,
                            _ => {}
                        }
                    }
                    if !name.is_empty() {
                        bindings.insert(name.to_string(), val.to_string());
                    }
                }
            }
            break;
        }
        curr = parent.parent();
    }
    bindings
}

fn is_escaped_script_json_expr(expr: &str, bindings: &HashMap<String, String>) -> bool {
    if expr.contains("escape_json_str_for_script")
        || expr.contains("escape_json_for_script")
        || expr.contains("SEC-SCRIPT-JSON-EXEMPT")
    {
        return true;
    }
    let trimmed = expr.trim();
    if let Some(rhs) = bindings.get(trimmed) {
        return rhs.contains("escape_json_str_for_script")
            || rhs.contains("escape_json_for_script")
            || !rhs.contains("serde_json::to_string");
    }
    false
}

/// Scan a Rust SSR route file with Tree-Sitter CST for any `*Template` struct field
/// ending in `_json` or `_js` calling `serde_json::to_string` without escaping.
#[must_use]
pub fn scan_template_script_json_fields(file: &Path, content: &str) -> Vec<ScmQueryViolation> {
    let path_str = file.to_string_lossy().replace('\\', "/");
    let is_canary = path_str.contains("canary_sec_universal_script_safe");
    let layout = crate::layout::WorkspaceLayout::cached_or_default();
    let is_route_rs = (path_str.contains("/src/routes/")
        || layout
            .web_route_markers
            .iter()
            .any(|m| path_str.contains(m.as_str())))
        && !path_str.contains("/rpc/")
        && path_str.ends_with(".rs");
    if !is_canary && !is_route_rs {
        return Vec::new();
    }
    let eval_owned;
    let eval_content = if is_canary {
        content
    } else {
        eval_owned = crate::ast::strip_cfg_test_blocks(content);
        &eval_owned
    };
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&tree_sitter_rust::language()).is_err() {
        return Vec::new();
    }
    let (Some(tree), Some(query)) = (
        parser.parse(eval_content, None),
        TEMPLATE_FIELD_QUERY.as_ref(),
    ) else {
        return Vec::new();
    };
    collect_template_field_violations(file, eval_content, &tree, query)
}

fn collect_template_field_violations(
    file: &Path,
    eval_content: &str,
    tree: &tree_sitter::Tree,
    query: &tree_sitter::Query,
) -> Vec<ScmQueryViolation> {
    let mut violations = Vec::new();
    let mut cursor = tree_sitter::QueryCursor::new();
    for m in cursor.matches(query, tree.root_node(), eval_content.as_bytes()) {
        let (mut tname, mut fname, mut fval, mut snode, mut line) = ("", "", "", None, 1usize);
        for cap in m.captures {
            let txt = cap.node.utf8_text(eval_content.as_bytes()).unwrap_or("");
            match query.capture_names()[cap.index as usize] {
                "struct_expr" => snode = Some(cap.node),
                "tname" => tname = txt,
                "fname" => fname = txt,
                "fval" => fval = txt,
                "finit" => line = cap.node.start_position().row + 1,
                _ => {}
            }
        }
        if !(fname.ends_with("_json") || fname.ends_with("_js")) {
            continue;
        }
        let Some(sn) = snode else { continue };
        let bindings = collect_enclosing_let_bindings(sn, eval_content);
        let raw = if fval.is_empty() { fname } else { fval.trim() };
        let uses_serde = raw.contains("serde_json::to_string")
            || bindings
                .get(raw)
                .is_some_and(|rhs| rhs.contains("serde_json::to_string"));
        if uses_serde && !is_escaped_script_json_expr(raw, &bindings) {
            violations.push(ScmQueryViolation {
                rule_code: "SEC-UNIVERSAL-SCRIPT-SAFE-001",
                severity: Severity::Critical,
                description: format!(
                    "Template '{tname}' field '{fname}' serializes JSON via serde_json::to_string without escape_json_str_for_script()"
                ),
                file_path: file.to_path_buf(),
                line,
            });
        }
    }
    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_script_json_query_compiles_and_catches_multi_field_template() {
        let sample = r#"
            pub fn render() -> DemoTemplate {
                let safe_json = escape_json_str_for_script(&serde_json::to_string(&1).unwrap());
                let raw_json = serde_json::to_string(&2).unwrap();
                DemoTemplate { safe_json, raw_json }
            }
        "#;
        let v = scan_template_script_json_fields(Path::new("apps/app/src/routes/demo.rs"), sample);
        assert_eq!(v.len(), 1, "got: {v:?}");
        assert!(v[0].description.contains("raw_json"));
    }
}
