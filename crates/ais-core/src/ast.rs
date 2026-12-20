//! Universal AST & Semantic Query Abstractions
//!
//! Provides language-agnostic AST node extraction and structural semantic queries
//! across Rust, TypeScript, JavaScript, Python, and SQL:
//! - Function and method declarations with parameter and return signatures
//! - Call expression tracking and method invocation graphs
//! - Module imports, exports, and namespace boundaries
//! - Nested scope tracking and loop/block nesting depth

use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportedLanguage {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Swift,
    Kotlin,
    C,
    Cpp,
    Sql,
    Html,
    Unknown,
}

impl SupportedLanguage {
    pub fn from_path(path: &Path) -> Self {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "rs" => Self::Rust,
            "ts" | "tsx" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" => Self::Python,
            "swift" => Self::Swift,
            "kt" | "kts" => Self::Kotlin,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "sql" => Self::Sql,
            "html" | "htm" => Self::Html,
            _ => Self::Unknown,
        }
    }

    pub fn is_scannable(&self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

#[derive(Default)]
pub(crate) struct RustLexState {
    raw_string_hashes: Option<usize>,
    block_comment_depth: usize,
    in_string: bool,
}

impl RustLexState {
    pub(crate) fn is_inside_literal_or_comment(&self) -> bool {
        self.raw_string_hashes.is_some() || self.block_comment_depth > 0 || self.in_string
    }
}

/// Returns a masked copy of `line` with comments and string/raw-string contents replaced by spaces
/// while updating `state` across line boundaries.
pub(crate) fn mask_rust_non_code_line(line: &str, state: &mut RustLexState) -> String {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(line.len());

    while i < bytes.len() {
        if state.block_comment_depth > 0 {
            if bytes[i..].starts_with(b"/*") {
                state.block_comment_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if bytes[i..].starts_with(b"*/") {
                state.block_comment_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else {
                let ch_len = line[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push(' ');
                i += ch_len;
            }
            continue;
        }
        if let Some(hashes) = state.raw_string_hashes {
            if bytes[i] == b'"'
                && i + 1 + hashes <= bytes.len()
                && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
            {
                state.raw_string_hashes = None;
                out.push_str(&" ".repeat(1 + hashes));
                i += 1 + hashes;
            } else {
                let ch_len = line[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push(' ');
                i += ch_len;
            }
            continue;
        }
        if state.in_string {
            if bytes[i] == b'\\' {
                let step = 2.min(bytes.len() - i);
                out.push_str(&" ".repeat(step));
                i += step;
            } else if bytes[i] == b'"' {
                state.in_string = false;
                out.push(' ');
                i += 1;
            } else {
                let ch_len = line[i..].chars().next().map_or(1, |c| c.len_utf8());
                out.push(' ');
                i += ch_len;
            }
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            break;
        }
        if bytes[i..].starts_with(b"/*") {
            state.block_comment_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if let Some((hashes, next_i)) = try_start_raw_string(bytes, i) {
            state.raw_string_hashes = Some(hashes);
            out.push_str(&" ".repeat(next_i - i));
            i = next_i;
            continue;
        }
        if bytes[i] == b'"' {
            state.in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        if let Some(next_i) = try_skip_char_literal(line, i) {
            out.push_str(&" ".repeat(next_i - i));
            i = next_i;
            continue;
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

#[inline]
fn is_rust_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn try_start_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_rust_ident_byte(bytes[i - 1]) {
        return None;
    }
    let r_pos = if bytes[i] == b'r' {
        i
    } else if (bytes[i] == b'b' || bytes[i] == b'c') && bytes.get(i + 1) == Some(&b'r') {
        i + 1
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while bytes.get(r_pos + 1 + hashes) == Some(&b'#') {
        hashes += 1;
    }
    if bytes.get(r_pos + 1 + hashes) == Some(&b'"') {
        Some((hashes, r_pos + 1 + hashes + 1))
    } else {
        None
    }
}

fn try_skip_char_literal(line: &str, i: usize) -> Option<usize> {
    let bytes = line.as_bytes();
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    let next = *bytes.get(i + 1)?;
    if next == b'\\' {
        let mut j = (i + 3).min(bytes.len());
        while j < bytes.len() && j <= i + 12 {
            if bytes[j] == b'\'' {
                return Some(j + 1);
            }
            if matches!(bytes[j], b' ' | b';' | b'\t') {
                break;
            }
            j += 1;
        }
        return None;
    }
    if line.is_char_boundary(i + 1) {
        if let Some(ch) = line[i + 1..].chars().next() {
            let end = i + 1 + ch.len_utf8();
            if ch != '\'' && bytes.get(end) == Some(&b'\'') {
                return Some(end + 1);
            }
        }
    }
    None
}

pub(crate) fn count_rust_syntax_braces(line: &str, state: &mut RustLexState) -> (i32, bool) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut delta = 0i32;
    let mut has_open = false;

    while i < bytes.len() {
        if state.block_comment_depth > 0 {
            if bytes[i..].starts_with(b"/*") {
                state.block_comment_depth += 1;
                i += 2;
            } else if bytes[i..].starts_with(b"*/") {
                state.block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(hashes) = state.raw_string_hashes {
            if bytes[i] == b'"'
                && i + 1 + hashes <= bytes.len()
                && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
            {
                state.raw_string_hashes = None;
                i += 1 + hashes;
            } else {
                i += 1;
            }
            continue;
        }
        if state.in_string {
            if bytes[i] == b'\\' {
                i += 2.min(bytes.len() - i);
            } else if bytes[i] == b'"' {
                state.in_string = false;
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            break;
        }
        if bytes[i..].starts_with(b"/*") {
            state.block_comment_depth = 1;
            i += 2;
            continue;
        }
        if let Some((hashes, next_i)) = try_start_raw_string(bytes, i) {
            state.raw_string_hashes = Some(hashes);
            i = next_i;
            continue;
        }
        if bytes[i] == b'"' {
            state.in_string = true;
            i += 1;
            continue;
        }
        if let Some(next_i) = try_skip_char_literal(line, i) {
            i = next_i;
            continue;
        }
        if bytes[i] == b'{' {
            delta += 1;
            has_open = true;
        } else if bytes[i] == b'}' {
            delta -= 1;
        }
        i += 1;
    }

    (delta, has_open)
}

/// Strips only the specific `#[cfg(test)]` item or module block while preserving all production code before and after it.
pub fn strip_cfg_test_blocks(content: &str) -> String {
    if !content.contains("#[cfg(test")
        && !content.contains("#[cfg(any(test")
        && !content.contains("#[test]")
        && !content.contains("#[tokio::test]")
        && !content.contains("mod tests")
        && !content.contains("mod test")
    {
        return content.to_string();
    }

    let mut result = String::with_capacity(content.len());
    let mut in_test_block = false;
    let mut brace_depth = 0;
    let mut found_open_brace = false;
    let mut lex_state = RustLexState::default();

    for line in content.lines() {
        let trimmed = line.trim();

        let is_mod_tests = trimmed.starts_with("mod tests")
            || trimmed.starts_with("pub mod tests")
            || trimmed.starts_with("pub(crate) mod tests")
            || trimmed == "mod test"
            || trimmed.starts_with("mod test ")
            || trimmed.starts_with("mod test{")
            || trimmed == "pub mod test"
            || trimmed.starts_with("pub mod test ")
            || trimmed.starts_with("pub mod test{");

        let in_literal_or_comment = lex_state.raw_string_hashes.is_some()
            || lex_state.block_comment_depth > 0
            || lex_state.in_string;

        if !in_literal_or_comment
            && (trimmed.starts_with("#[cfg(test")
                || trimmed.starts_with("#[cfg(any(test")
                || trimmed.starts_with("#[test]")
                || trimmed.starts_with("#[tokio::test]")
                || is_mod_tests)
        {
            if !in_test_block {
                in_test_block = true;
                brace_depth = 0;
                found_open_brace = false;
            }
            let (delta, has_open) = count_rust_syntax_braces(line, &mut lex_state);
            brace_depth += delta;
            if has_open {
                found_open_brace = true;
            }
            result.push('\n');
            continue;
        }

        let (delta, has_open) = count_rust_syntax_braces(line, &mut lex_state);

        if in_test_block {
            brace_depth += delta;
            if has_open {
                found_open_brace = true;
            }

            if (found_open_brace && brace_depth <= 0)
                || (!found_open_brace && !trimmed.starts_with("#[") && trimmed.ends_with(';'))
            {
                in_test_block = false;
                found_open_brace = false;
                brace_depth = 0;
            }
            result.push('\n');
            continue;
        }

        result.push_str(line);
        result.push('\n');
    }

    result
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Class,
    Import,
    CallExpression,
    LoopBlock,
}

#[derive(Debug, Clone)]
pub struct AstNodeSummary {
    pub kind: NodeKind,
    pub name: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
    pub nesting_depth: usize,
    pub text_snippet: String,
}

static RUST_FN_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r"^\s*(?:pub(?:\([^\)]+\))?\s+)?(?:async\s+)?(?:const\s+)?fn\s+([a-zA-Z0-9_]+)",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static RUST_STRUCT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r"^\s*(?:pub(?:\([^\)]+\))?\s+)?(?:struct|enum|trait)\s+([a-zA-Z0-9_]+)",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static RUST_USE_RE: LazyLock<regex::Regex> =
    LazyLock::new(
        || match regex::Regex::new(r"^\s*(?:pub(?:\([^)]+\))?\s+)?use\s+([^;]+);") {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        },
    );

static TS_FN_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r"(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([a-zA-Z0-9_]+)|(?:const|let|var)\s+([a-zA-Z0-9_]+)\s*=\s*(?:async\s*)?\(",
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static TS_IMPORT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(
        r#"import\s+(?:\{[^}]*\}|\*\s+as\s+[a-zA-Z0-9_]+|[a-zA-Z0-9_]+)\s+from\s+['"]([^'"]+)['"]"#,
    ) {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

static PY_DEF_RE: LazyLock<regex::Regex> =
    LazyLock::new(
        || match regex::Regex::new(r"^\s*(?:async\s+)?def\s+([a-zA-Z0-9_]+)\s*\(") {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        },
    );

static PY_CLASS_RE: LazyLock<regex::Regex> =
    LazyLock::new(
        || match regex::Regex::new(r"^\s*class\s+([a-zA-Z0-9_]+)\s*(?:\(|:)") {
            Ok(r) => r,
            Err(e) => panic!("invalid regex: {e}"),
        },
    );

static PY_IMPORT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    match regex::Regex::new(r"^\s*(?:from\s+([a-zA-Z0-9_.]+)\s+import|import\s+([a-zA-Z0-9_.]+))") {
        Ok(r) => r,
        Err(e) => panic!("invalid regex: {e}"),
    }
});

fn extract_rust_tree_sitter(content: &str) -> Option<Vec<AstNodeSummary>> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_rust::language()).ok()?;
    let tree = parser.parse(content, None)?;
    let mut results = Vec::new();
    walk_rust_node(tree.root_node(), content, &mut results);
    Some(results)
}

fn node_snippet(node: tree_sitter::Node<'_>, content: &str) -> String {
    node.utf8_text(content.as_bytes())
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string()
}

fn node_name(node: tree_sitter::Node<'_>, content: &str) -> Option<String> {
    node.child_by_field_name("name")
        .and_then(|n| n.utf8_text(content.as_bytes()).ok())
        .map(ToString::to_string)
}

fn classify_rust_node(
    node: tree_sitter::Node<'_>,
    content: &str,
    depth: usize,
) -> Option<AstNodeSummary> {
    let kind = node.kind();
    let start_line = node.start_position().row + 1;
    let end_line = node.end_position().row + 1;

    match kind {
        "function_item" => {
            let name = node_name(node, content);
            let snippet = node_snippet(node, content);
            Some(AstNodeSummary {
                kind: if depth > 0 {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                },
                name,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: snippet,
            })
        }
        "struct_item" | "enum_item" | "trait_item" => {
            let name = node_name(node, content);
            let snippet = node_snippet(node, content);
            let ast_kind = match kind {
                "enum_item" => NodeKind::Enum,
                "trait_item" => NodeKind::Trait,
                _ => NodeKind::Struct,
            };
            Some(AstNodeSummary {
                kind: ast_kind,
                name,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: snippet,
            })
        }
        "use_declaration" => {
            let full_text = node
                .utf8_text(content.as_bytes())
                .unwrap_or("")
                .replace('\n', " ");
            let collapsed = full_text.split_whitespace().collect::<Vec<_>>().join(" ");
            let without_vis = collapsed
                .strip_prefix("pub(crate) ")
                .or_else(|| collapsed.strip_prefix("pub(super) "))
                .or_else(|| collapsed.strip_prefix("pub "))
                .unwrap_or(&collapsed);
            let name = without_vis
                .strip_prefix("use ")
                .and_then(|s| s.strip_suffix(';'))
                .map(|s| s.trim().to_string())
                .or_else(|| Some(collapsed.clone()));
            Some(AstNodeSummary {
                kind: NodeKind::Import,
                name,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: collapsed,
            })
        }
        "mod_item" => {
            let has_body = node.child_by_field_name("body").is_some();
            if has_body {
                None
            } else {
                let mod_name = node_name(node, content)?;
                let snippet = node_snippet(node, content);
                Some(AstNodeSummary {
                    kind: NodeKind::Import,
                    name: Some(format!("mod::{mod_name}")),
                    start_line,
                    end_line,
                    nesting_depth: depth,
                    text_snippet: snippet,
                })
            }
        }
        _ => None,
    }
}

fn walk_rust_node(root: tree_sitter::Node<'_>, content: &str, results: &mut Vec<AstNodeSummary>) {
    let mut stack = vec![(root, 0usize)];
    const MAX_NODES: usize = 100_000;
    let mut count = 0;

    // POT-002: Bounded iteration stack
    while let Some((node, depth)) = stack.pop() {
        count += 1;
        if count >= MAX_NODES {
            break;
        }

        let kind = node.kind();
        if let Some(summary) = classify_rust_node(node, content, depth) {
            results.push(summary);
        }

        let next_depth = if matches!(kind, "impl_item" | "mod_item" | "function_item" | "block") {
            depth + 1
        } else {
            depth
        };

        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push((child, next_depth));
        }
    }
}

fn extract_typescript_tree_sitter(content: &str, is_tsx: bool) -> Option<Vec<AstNodeSummary>> {
    let mut parser = tree_sitter::Parser::new();
    let lang = if is_tsx {
        tree_sitter_typescript::language_tsx()
    } else {
        tree_sitter_typescript::language_typescript()
    };
    parser.set_language(&lang).ok()?;
    let tree = parser.parse(content, None)?;
    let mut results = Vec::new();
    walk_ts_node(tree.root_node(), content, &mut results);
    Some(results)
}

fn classify_ts_node(
    node: tree_sitter::Node<'_>,
    content: &str,
    depth: usize,
) -> Option<AstNodeSummary> {
    let kind = node.kind();
    let start_line = node.start_position().row + 1;
    let end_line = node.end_position().row + 1;

    match kind {
        "function_declaration" | "method_definition" => {
            let name = node_name(node, content);
            let snippet = node_snippet(node, content);
            Some(AstNodeSummary {
                kind: if kind == "method_definition" || depth > 0 {
                    NodeKind::Method
                } else {
                    NodeKind::Function
                },
                name,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: snippet,
            })
        }
        "class_declaration" => {
            let name = node_name(node, content);
            let snippet = node_snippet(node, content);
            Some(AstNodeSummary {
                kind: NodeKind::Class,
                name,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: snippet,
            })
        }
        "import_statement" => {
            let snippet = node_snippet(node, content);
            let source = node
                .child_by_field_name("source")
                .and_then(|n| n.utf8_text(content.as_bytes()).ok())
                .map(|s| s.trim_matches(|c| c == '\'' || c == '"').to_string());
            Some(AstNodeSummary {
                kind: NodeKind::Import,
                name: source,
                start_line,
                end_line,
                nesting_depth: depth,
                text_snippet: snippet,
            })
        }
        _ => None,
    }
}

fn walk_ts_node(root: tree_sitter::Node<'_>, content: &str, results: &mut Vec<AstNodeSummary>) {
    let mut stack = vec![(root, 0usize)];
    const MAX_NODES: usize = 100_000;
    let mut count = 0;

    // POT-002: Bounded iteration stack
    while let Some((node, depth)) = stack.pop() {
        count += 1;
        if count >= MAX_NODES {
            break;
        }

        let kind = node.kind();
        if let Some(summary) = classify_ts_node(node, content, depth) {
            results.push(summary);
        }

        let next_depth = if matches!(
            kind,
            "class_declaration" | "statement_block" | "function_declaration"
        ) {
            depth + 1
        } else {
            depth
        };

        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push((child, next_depth));
        }
    }
}

fn parse_regex_rust_declaration(
    trimmed: &str,
    idx: usize,
    nesting_depth: usize,
) -> Option<AstNodeSummary> {
    if let Some(cap) = RUST_FN_RE.captures(trimmed) {
        let m = cap.get(1)?;
        return Some(AstNodeSummary {
            kind: if nesting_depth > 0 {
                NodeKind::Method
            } else {
                NodeKind::Function
            },
            name: Some(m.as_str().to_string()),
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    if let Some(cap) = RUST_STRUCT_RE.captures(trimmed) {
        let m = cap.get(1)?;
        return Some(AstNodeSummary {
            kind: NodeKind::Struct,
            name: Some(m.as_str().to_string()),
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    if let Some(cap) = RUST_USE_RE.captures(trimmed) {
        let m = cap.get(1)?;
        return Some(AstNodeSummary {
            kind: NodeKind::Import,
            name: Some(m.as_str().to_string()),
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    None
}

fn parse_regex_ts_declaration(
    trimmed: &str,
    idx: usize,
    nesting_depth: usize,
) -> Option<AstNodeSummary> {
    if let Some(cap) = TS_FN_RE.captures(trimmed) {
        let name = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().to_string());
        return Some(AstNodeSummary {
            kind: NodeKind::Function,
            name,
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    if let Some(cap) = TS_IMPORT_RE.captures(trimmed) {
        let m = cap.get(1)?;
        return Some(AstNodeSummary {
            kind: NodeKind::Import,
            name: Some(m.as_str().to_string()),
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    None
}

fn parse_regex_py_declaration(
    trimmed: &str,
    idx: usize,
    nesting_depth: usize,
) -> Option<AstNodeSummary> {
    if let Some(cap) = PY_DEF_RE.captures(trimmed) {
        let m = cap.get(1)?;
        return Some(AstNodeSummary {
            kind: NodeKind::Function,
            name: Some(m.as_str().to_string()),
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    if let Some(cap) = PY_IMPORT_RE.captures(trimmed) {
        let name = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().to_string());
        return Some(AstNodeSummary {
            kind: NodeKind::Import,
            name,
            start_line: idx + 1,
            end_line: idx + 1,
            nesting_depth,
            text_snippet: trimmed.to_string(),
        });
    }

    None
}

fn update_py_delim_depth(line: &str, depth: &mut usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if matches!(b, b'(' | b'[' | b'{') {
            *depth += 1;
        } else if matches!(b, b')' | b']' | b'}') {
            *depth = depth.saturating_sub(1);
        }
        i += 1;
    }
}

fn extract_python_declarations(content: &str) -> Vec<AstNodeSummary> {
    let lines: Vec<&str> = content.lines().collect();
    let mut out: Vec<AstNodeSummary> = Vec::new();
    let mut active: Vec<(usize, usize)> = Vec::new(); // (index_in_out, indent)
    let mut in_triple: Option<&str> = None;
    let mut paren_depth = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if let Some(delim) = in_triple {
            if trimmed.contains(delim) {
                in_triple = None;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("\"\"\"") && trimmed.matches("\"\"\"").count() == 1 {
            in_triple = Some("\"\"\"");
            continue;
        }
        if trimmed.starts_with("'''") && trimmed.matches("'''").count() == 1 {
            in_triple = Some("'''");
            continue;
        }
        let prev_paren_depth = paren_depth;
        update_py_delim_depth(trimmed, &mut paren_depth);
        if prev_paren_depth > 0 {
            continue;
        }
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        while let Some(&(_, open_indent)) = active.last() {
            if indent <= open_indent && !trimmed.starts_with('@') {
                let (decl_idx, _) = active.pop().unwrap_or((0, 0));
                if let Some(d) = out.get_mut(decl_idx) {
                    let mut end_ln = idx;
                    while end_ln > d.start_line
                        && lines
                            .get(end_ln - 1)
                            .is_some_and(|l| l.trim().is_empty() || l.trim().starts_with('#'))
                    {
                        end_ln -= 1;
                    }
                    d.end_line = end_ln.max(d.start_line);
                }
            } else {
                break;
            }
        }

        if let Some(cap) = PY_CLASS_RE.captures(trimmed) {
            let name = cap.get(1).map(|m| m.as_str().to_string());
            let depth = active.len();
            let pos = out.len();
            out.push(AstNodeSummary {
                kind: NodeKind::Class,
                name,
                start_line: idx + 1,
                end_line: idx + 1,
                nesting_depth: depth,
                text_snippet: trimmed.to_string(),
            });
            active.push((pos, indent));
        } else if let Some(cap) = PY_DEF_RE.captures(trimmed) {
            let name = cap.get(1).map(|m| m.as_str().to_string());
            let depth = active.len();
            let kind = if depth > 0 {
                NodeKind::Method
            } else {
                NodeKind::Function
            };
            let pos = out.len();
            out.push(AstNodeSummary {
                kind,
                name,
                start_line: idx + 1,
                end_line: idx + 1,
                nesting_depth: depth,
                text_snippet: trimmed.to_string(),
            });
            active.push((pos, indent));
        } else if let Some(cap) = PY_IMPORT_RE.captures(trimmed) {
            let name = cap
                .get(1)
                .or_else(|| cap.get(2))
                .map(|m| m.as_str().to_string());
            out.push(AstNodeSummary {
                kind: NodeKind::Import,
                name,
                start_line: idx + 1,
                end_line: idx + 1,
                nesting_depth: active.len(),
                text_snippet: trimmed.to_string(),
            });
        }
    }
    let last_non_empty = lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .map_or(lines.len(), |i| i + 1);
    for (decl_idx, _) in active {
        if let Some(d) = out.get_mut(decl_idx) {
            d.end_line = last_non_empty.max(d.start_line);
        }
    }
    out
}

fn parse_regex_swift_declaration(
    trimmed: &str,
    idx: usize,
    nesting_depth: usize,
) -> Option<AstNodeSummary> {
    if let Some(rest) = trimmed.strip_prefix("import ") {
        let name = rest.split_whitespace().next().unwrap_or("").to_string();
        if !name.is_empty() {
            return Some(AstNodeSummary {
                kind: NodeKind::Import,
                name: Some(name),
                start_line: idx + 1,
                end_line: idx + 1,
                nesting_depth,
                text_snippet: trimmed.to_string(),
            });
        }
    }
    let clean = trimmed
        .trim_start_matches("public ")
        .trim_start_matches("private ")
        .trim_start_matches("internal ")
        .trim_start_matches("fileprivate ")
        .trim_start_matches("open ")
        .trim_start_matches("static ")
        .trim_start_matches("override ")
        .trim_start_matches("final ");
    let (kind, rest) = if let Some(r) = clean.strip_prefix("func ") {
        (NodeKind::Function, r)
    } else if let Some(r) = clean.strip_prefix("struct ") {
        (NodeKind::Struct, r)
    } else if let Some(r) = clean.strip_prefix("class ") {
        (NodeKind::Struct, r)
    } else if let Some(r) = clean.strip_prefix("enum ") {
        (NodeKind::Enum, r)
    } else {
        return None;
    };
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(AstNodeSummary {
        kind,
        name: Some(name),
        start_line: idx + 1,
        end_line: idx + 1,
        nesting_depth,
        text_snippet: trimmed.to_string(),
    })
}

fn parse_regex_kotlin_declaration(
    trimmed: &str,
    idx: usize,
    nesting_depth: usize,
) -> Option<AstNodeSummary> {
    if let Some(rest) = trimmed.strip_prefix("import ") {
        let name = rest.split_whitespace().next().unwrap_or("").to_string();
        if !name.is_empty() {
            return Some(AstNodeSummary {
                kind: NodeKind::Import,
                name: Some(name),
                start_line: idx + 1,
                end_line: idx + 1,
                nesting_depth,
                text_snippet: trimmed.to_string(),
            });
        }
    }
    let clean = trimmed
        .trim_start_matches("public ")
        .trim_start_matches("private ")
        .trim_start_matches("internal ")
        .trim_start_matches("protected ")
        .trim_start_matches("override ")
        .trim_start_matches("suspend ");
    let (kind, rest) = if let Some(r) = clean.strip_prefix("fun ") {
        (NodeKind::Function, r)
    } else if let Some(r) = clean.strip_prefix("class ") {
        (NodeKind::Struct, r)
    } else if let Some(r) = clean.strip_prefix("object ") {
        (NodeKind::Struct, r)
    } else if let Some(r) = clean.strip_prefix("interface ") {
        (NodeKind::Trait, r)
    } else {
        return None;
    };
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(AstNodeSummary {
        kind,
        name: Some(name),
        start_line: idx + 1,
        end_line: idx + 1,
        nesting_depth,
        text_snippet: trimmed.to_string(),
    })
}

fn count_structural_braces_in_line(line: &str, in_block_comment: &mut bool) -> (usize, usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < bytes.len() {
        if *in_block_comment {
            if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i + 1] == b'*' {
                *in_block_comment = true;
                i += 2;
                continue;
            }
        }
        match bytes[i] {
            b'"' => in_string = true,
            b'{' => opens += 1,
            b'}' => closes += 1,
            _ => {}
        }
        i += 1;
    }
    (opens, closes)
}

fn extract_brace_scoped_declarations(
    content: &str,
    lang: SupportedLanguage,
) -> Vec<AstNodeSummary> {
    let mut declarations = Vec::new();
    let mut nesting_depth = 0usize;
    let mut in_block_comment = false;
    // Stack of `(decl_idx, depth_before_opening_brace)` for open braced declarations.
    let mut active: Vec<(usize, usize)> = Vec::new();
    // Multiline signature whose `{` appears on a following line.
    let mut pending: Option<(usize, usize)> = None;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let (opens, closes) = count_structural_braces_in_line(line, &mut in_block_comment);
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            nesting_depth = (nesting_depth + opens).saturating_sub(closes);
            continue;
        }

        let decl = match lang {
            SupportedLanguage::Rust => parse_regex_rust_declaration(trimmed, idx, nesting_depth),
            SupportedLanguage::TypeScript | SupportedLanguage::JavaScript => {
                parse_regex_ts_declaration(trimmed, idx, nesting_depth)
            }
            SupportedLanguage::Python => parse_regex_py_declaration(trimmed, idx, nesting_depth),
            SupportedLanguage::Swift => parse_regex_swift_declaration(trimmed, idx, nesting_depth),
            SupportedLanguage::Kotlin => {
                parse_regex_kotlin_declaration(trimmed, idx, nesting_depth)
            }
            _ => None,
        };

        if let Some(d) = decl {
            let is_import = matches!(d.kind, NodeKind::Import);
            let decl_depth = nesting_depth;
            let pos = declarations.len();
            declarations.push(d);
            if !is_import {
                pending = Some((pos, decl_depth));
            }
        }

        let next_depth = (nesting_depth + opens).saturating_sub(closes);
        if opens > 0 {
            if let Some((pos, decl_depth)) = pending.take() {
                if next_depth > decl_depth {
                    active.push((pos, decl_depth));
                } else if let Some(d) = declarations.get_mut(pos) {
                    d.end_line = (idx + 1).max(d.start_line);
                }
            }
        }
        while let Some(&(pos, decl_depth)) = active.last() {
            if next_depth <= decl_depth {
                active.pop();
                if let Some(d) = declarations.get_mut(pos) {
                    d.end_line = (idx + 1).max(d.start_line);
                }
            } else {
                break;
            }
        }
        nesting_depth = next_depth;
    }

    let last_line = content.lines().count().max(1);
    for (pos, _) in active {
        if let Some(d) = declarations.get_mut(pos) {
            d.end_line = last_line.max(d.start_line);
        }
    }

    declarations
}

pub fn extract_named_declarations(content: &str, lang: SupportedLanguage) -> Vec<AstNodeSummary> {
    match lang {
        SupportedLanguage::Rust => {
            if let Some(nodes) = extract_rust_tree_sitter(content) {
                return nodes;
            }
        }
        SupportedLanguage::TypeScript | SupportedLanguage::JavaScript => {
            if let Some(nodes) = extract_typescript_tree_sitter(content, true) {
                return nodes;
            }
        }
        SupportedLanguage::Python => {
            return extract_python_declarations(content);
        }
        _ => {}
    }

    extract_brace_scoped_declarations(content, lang)
}

#[derive(Debug, Clone)]
pub enum SemanticAstQuery {
    FunctionDeclaration { name_contains: String },
    ImportDeclaration { module_prefix: String },
}

pub fn query_ast(
    content: &str,
    lang: SupportedLanguage,
    query: &SemanticAstQuery,
) -> Vec<AstNodeSummary> {
    let nodes = extract_named_declarations(content, lang);
    match query {
        SemanticAstQuery::FunctionDeclaration { name_contains } => nodes
            .into_iter()
            .filter(|n| matches!(n.kind, NodeKind::Function | NodeKind::Method))
            .filter(|n| n.name.as_deref().unwrap_or("").contains(name_contains))
            .collect(),
        SemanticAstQuery::ImportDeclaration { module_prefix } => nodes
            .into_iter()
            .filter(|n| n.kind == NodeKind::Import)
            .filter(|n| n.name.as_deref().unwrap_or("").contains(module_prefix))
            .collect(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstPatternViolation {
    pub rule_code: &'static str,
    pub description: String,
    pub start_line: usize,
    pub end_line: usize,
    pub snippet: String,
}

fn has_test_attribute_before(node: tree_sitter::Node<'_>, content: &str) -> bool {
    let mut sib = node.prev_named_sibling();
    while let Some(prev) = sib {
        if prev.kind() == "attribute_item" {
            let text = prev.utf8_text(content.as_bytes()).unwrap_or("");
            if text.contains("cfg(test)")
                || text.contains("#[test]")
                || text.contains("tokio::test")
            {
                return true;
            }
            sib = prev.prev_named_sibling();
        } else {
            break;
        }
    }
    false
}

fn is_in_test_or_static_init(node: tree_sitter::Node<'_>, content: &str) -> bool {
    let mut curr = Some(node);
    while let Some(n) = curr {
        match n.kind() {
            "function_item" | "mod_item" => {
                if has_test_attribute_before(n, content) {
                    return true;
                }
                let start = n.start_byte();
                let mut end = (start + 120).min(content.len());
                while end > start && !content.is_char_boundary(end) {
                    end -= 1;
                }
                let header = &content[start..end];
                if header.contains("#[test]")
                    || header.contains("#[tokio::test]")
                    || header.contains("mod tests")
                {
                    return true;
                }
            }
            "static_item" => {
                let text = n.utf8_text(content.as_bytes()).unwrap_or("");
                if text.contains("LazyLock::new") || text.contains("OnceLock") {
                    return true;
                }
            }
            _ => {}
        }
        curr = n.parent();
    }
    false
}

pub fn scan_tree_sitter_structural_violations(content: &str) -> Vec<AstPatternViolation> {
    let mut violations = Vec::new();
    let language = tree_sitter_rust::language();
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return violations;
    }
    let Some(tree) = parser.parse(content, None) else {
        return violations;
    };

    let unwrap_scm = r#"
        (call_expression
          function: (field_expression
            field: (field_identifier) @method (#match? @method "^(unwrap|expect)$"))
        ) @call
    "#;

    if let Ok(query) = tree_sitter::Query::new(&language, unwrap_scm) {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(&query, tree.root_node(), content.as_bytes()) {
            for capture in m.captures {
                if query.capture_names()[capture.index as usize] == "call" {
                    if is_in_test_or_static_init(capture.node, content) {
                        continue;
                    }
                    let start_line = capture.node.start_position().row + 1;
                    let line_text = content.lines().nth(start_line - 1).unwrap_or("");
                    if line_text.contains("UI-EXEMPT")
                        || line_text.contains("compliance:ignore")
                        || line_text.contains("PANIC-EXEMPT")
                    {
                        continue;
                    }
                    let end_line = capture.node.end_position().row + 1;
                    let snippet = capture
                        .node
                        .utf8_text(content.as_bytes())
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    violations.push(AstPatternViolation {
                        rule_code: "PANIC-001",
                        description: "Tree-Sitter Query AST match: Unchecked unwrap/expect in control flow; use ? operator or error propagation".to_string(),
                        start_line,
                        end_line,
                        snippet,
                    });
                }
            }
        }
    }

    let host_iso_scm = r#"(string_literal) @lit"#;
    if let Ok(query) = tree_sitter::Query::new(&language, host_iso_scm) {
        let mut cursor = tree_sitter::QueryCursor::new();
        for m in cursor.matches(&query, tree.root_node(), content.as_bytes()) {
            for capture in m.captures {
                if is_in_test_or_static_init(capture.node, content) {
                    continue;
                }
                let text = capture.node.utf8_text(content.as_bytes()).unwrap_or("");
                if ["/dev/shm/", "10.42.", "192.168.", "/proc/vmstat"]
                    .iter()
                    .any(|p| text.contains(p))
                {
                    violations.push(AstPatternViolation {
                        rule_code: "HOST-ISO-002",
                        description: "Tree-Sitter AST match: Hardcoded host LAN/shm/proc literal in production code".to_string(),
                        start_line: capture.node.start_position().row + 1,
                        end_line: capture.node.end_position().row + 1,
                        snippet: text.to_string(),
                    });
                }
            }
        }
    }

    violations
}

/// Strip JS/TS/JSX/TSX `//` and `/* ... */` comments while preserving `'...'`, `"..."`,
/// template literals `` `...` `` (including URLs like `"https://..."`), and `\n` line counts.
pub fn strip_js_ts_comments_quote_aware(content: &str) -> String {
    thread_local! {
        static JS_STRIP_MEMO: std::cell::RefCell<Option<(String, String)>> =
            const { std::cell::RefCell::new(None) };
    }
    let cached = JS_STRIP_MEMO.with(|cell| {
        cell.borrow()
            .as_ref()
            .and_then(|(prev_in, prev_out)| (prev_in == content).then(|| prev_out.clone()))
    });
    if let Some(hit) = cached {
        return hit;
    }
    let stripped = strip_js_ts_comments_quote_aware_uncached(content);
    JS_STRIP_MEMO.with(|cell| {
        *cell.borrow_mut() = Some((content.to_string(), stripped.clone()));
    });
    stripped
}

fn strip_js_ts_comments_quote_aware_uncached(content: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LexMode {
        Code,
        SingleQuote,
        DoubleQuote,
        Template,
        LineComment,
        BlockComment,
    }
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut mode = LexMode::Code;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match mode {
            LexMode::Code => {
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    mode = LexMode::LineComment;
                    i += 2;
                    continue;
                }
                if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    mode = LexMode::BlockComment;
                    i += 2;
                    continue;
                }
                if b == b'\'' {
                    mode = LexMode::SingleQuote;
                    escaped = false;
                } else if b == b'"' {
                    mode = LexMode::DoubleQuote;
                    escaped = false;
                } else if b == b'`' {
                    mode = LexMode::Template;
                    escaped = false;
                }
                out.push(b);
                i += 1;
            }
            LexMode::SingleQuote | LexMode::DoubleQuote | LexMode::Template => {
                out.push(b);
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if (mode == LexMode::SingleQuote && b == b'\'')
                    || (mode == LexMode::DoubleQuote && b == b'"')
                    || (mode == LexMode::Template && b == b'`')
                {
                    mode = LexMode::Code;
                }
                i += 1;
            }
            LexMode::LineComment => {
                if b == b'\n' {
                    out.push(b'\n');
                    mode = LexMode::Code;
                }
                i += 1;
            }
            LexMode::BlockComment => {
                if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(b' ');
                    mode = LexMode::Code;
                    i += 2;
                    continue;
                }
                if b == b'\n' {
                    out.push(b'\n');
                }
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tree_sitter_scm_query_finds_unwrap() {
        let code = r#"
            pub fn handle_request() -> String {
                let opt = Some(42);
                let val = opt.unwrap();
                format!("{}", val)
            }
        "#;
        let violations = scan_tree_sitter_structural_violations(code);
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].rule_code, "PANIC-001");
        assert_eq!(violations[0].start_line, 4);
    }

    #[test]
    fn test_tree_sitter_scm_query_skips_cfg_test_and_lazylock() {
        let code = r#"
            static RE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| Some("ok").unwrap().to_string());
            #[cfg(test)]
            mod custom_tests {
                #[test]
                fn helper() {
                    let x = Some(1).unwrap();
                    assert_eq!(x, 1);
                }
            }
        "#;
        let violations = scan_tree_sitter_structural_violations(code);
        assert!(
            violations.is_empty(),
            "expected 0 violations, got {violations:?}"
        );
    }

    #[test]
    fn test_rust_ast_declarations() {
        let code = r#"
            use adapters::db::LibSqlRepo;
            pub async fn process_offer(user: &User) -> Result<()> {
                let x = 1;
            }
            pub struct UserOffer;
            pub enum OfferState { Open }
            pub trait OfferCheck { fn ok(&self) -> bool; }
        "#;
        let nodes = extract_named_declarations(code, SupportedLanguage::Rust);
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("process_offer") && n.kind == NodeKind::Function));
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("UserOffer") && n.kind == NodeKind::Struct));
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("OfferState") && n.kind == NodeKind::Enum));
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("OfferCheck") && n.kind == NodeKind::Trait));
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("adapters::db::LibSqlRepo")
                && n.kind == NodeKind::Import));
    }
    #[test]
    fn test_rust_tree_sitter_multiline_bounds() {
        let code = "struct Service;\n\nimpl Service {\n    pub fn calculate_score(&self) -> u32 {\n        let a = 1;\n        let b = 2;\n        a + b\n    }\n}\n";
        let nodes = extract_named_declarations(code, SupportedLanguage::Rust);
        let calc_fn = nodes
            .iter()
            .find(|n| n.name.as_deref() == Some("calculate_score"))
            .expect("should find calculate_score");
        assert_eq!(calc_fn.kind, NodeKind::Method);
        assert_eq!(calc_fn.start_line, 4);
        assert_eq!(calc_fn.end_line, 8);
        assert!(calc_fn.nesting_depth >= 1);
    }

    #[test]
    fn test_ts_ast_declarations() {
        let code = r#"
            import { useState } from 'react';
            export async function fetchProfile(id: string) { return id; }
        "#;
        let nodes = extract_named_declarations(code, SupportedLanguage::TypeScript);
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("fetchProfile")));
        assert!(nodes.iter().any(|n| n.name.as_deref() == Some("react")));
    }

    #[test]
    fn test_py_ast_declarations() {
        let code = r#"
            from os import path
            def calculate_risk(metric):
                pass
        "#;
        let nodes = extract_named_declarations(code, SupportedLanguage::Python);
        assert!(nodes
            .iter()
            .any(|n| n.name.as_deref() == Some("calculate_risk")));
        assert!(nodes.iter().any(|n| n.name.as_deref() == Some("os")));
    }

    #[test]
    fn test_strip_cfg_test_blocks() {
        let code = r#"
pub fn prod_a() -> i32 { 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_prod_a() {
        assert_eq!(prod_a(), 1);
    }
}

pub fn prod_b() -> i32 { 2 }
"#;
        let stripped = strip_cfg_test_blocks(code);
        assert!(stripped.contains("pub fn prod_a"));
        assert!(stripped.contains("pub fn prod_b"));
        assert!(!stripped.contains("test_prod_a"));
        assert!(!stripped.contains("mod tests"));
    }

    #[test]
    fn test_strip_cfg_test_blocks_handles_raw_strings_comments_and_char_literals() {
        let code = r####"
pub fn prod_before() -> &'static str {
    let _nested = r#"
#[cfg(test)]
mod decoy_inside_raw_string {}
"#;
    "ok"
}

#[cfg(test)]
mod tests {
    #[test]
    fn lexer_edge_cases() {
        let _zero_hash = r"}}}";
        let _two_hash = r##"{"##;
        let _three_hash = r###"
        }}
        "###;
        let _char_l = '{';
        let _char_r = '}';
        let _char_q = '"';
        let _char_u = '\u{7b}';
        /* nested /* { */ } comment */
        let _life: &'static str = "hi";
        assert_eq!(_life, "hi");
    }
}

pub fn prod_after() -> i32 { 42 }
"####;
        let stripped = strip_cfg_test_blocks(code);
        assert!(stripped.contains("pub fn prod_before"));
        assert!(stripped.contains("decoy_inside_raw_string"));
        assert!(stripped.contains("pub fn prod_after"));
        assert!(!stripped.contains("lexer_edge_cases"));
        assert!(!stripped.contains("_two_hash"));
    }

    #[test]
    fn test_strip_js_ts_comments_quote_aware_preserves_urls_and_lines() {
        let src = "const u = \"https://example.com//keep\"; // drop line comment\n/* multi\nline */\nconst t = `http://x/*keep*/`;\nconst ok = true;\n";
        let stripped = strip_js_ts_comments_quote_aware(src);
        assert!(stripped.contains("https://example.com//keep"));
        assert!(stripped.contains("http://x/*keep*/"));
        assert!(!stripped.contains("drop line comment"));
        assert!(!stripped.contains("multi"));
        assert_eq!(stripped.lines().count(), src.lines().count());
    }

    #[test]
    fn test_extract_swift_and_kotlin_declarations() {
        let swift = "import WebKit\npublic struct S {\n  private func handle() {}\n}\n";
        let sw = extract_named_declarations(swift, SupportedLanguage::Swift);
        assert!(sw.iter().any(|d| d.name.as_deref() == Some("WebKit")));
        assert!(sw.iter().any(|d| d.name.as_deref() == Some("handle")));

        let kt = "import android.webkit.WebView\nclass Bridge {\n  fun ping() {}\n}\n";
        let kn = extract_named_declarations(kt, SupportedLanguage::Kotlin);
        assert!(kn.iter().any(|d| d.name.as_deref() == Some("Bridge")));
        assert!(kn.iter().any(|d| d.name.as_deref() == Some("ping")));
    }

    #[test]
    fn test_swift_and_kotlin_brace_balanced_end_line_spans() {
        let swift = "\
import Foundation
final class BridgeHandler {
    func presentSafari(
        url: URL,
        flags: [String]
    ) {
        if url.scheme == \"https\" {
            let _brace = \"}}\" // } ignored
        }
    }

    func smallHelper() -> Int {
        1
    }
}
";
        let sw = extract_named_declarations(swift, SupportedLanguage::Swift);
        let present = sw
            .iter()
            .find(|d| d.name.as_deref() == Some("presentSafari"))
            .expect("presentSafari");
        assert_eq!(present.start_line, 3);
        assert_eq!(present.end_line, 10);
        let small = sw
            .iter()
            .find(|d| d.name.as_deref() == Some("smallHelper"))
            .expect("smallHelper");
        assert_eq!(small.start_line, 12);
        assert_eq!(small.end_line, 14);

        let kt = "\
class HealthRepo {
    suspend fun collect(flag: Boolean): Int {
        if (flag) {
            return 1
        }
        return 0
    }
}
";
        let kn = extract_named_declarations(kt, SupportedLanguage::Kotlin);
        let collect = kn
            .iter()
            .find(|d| d.name.as_deref() == Some("collect"))
            .expect("collect");
        assert_eq!(collect.start_line, 2);
        assert_eq!(collect.end_line, 7);
    }
}
