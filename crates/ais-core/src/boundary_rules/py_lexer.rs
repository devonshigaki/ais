pub(super) fn strip_py_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut escape = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            escape = true;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = !in_sq;
        } else if !in_sq && b == b'"' {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq && b == b'#' {
            return &line[..i];
        }
    }
    line
}

pub(super) fn strip_py_comments(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_triple: Option<u8> = None;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_triple {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q && i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q {
                in_triple = None;
                i += 3;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if escape {
            escape = false;
            out.push(b as char);
            i += 1;
            continue;
        }
        if (in_sq || in_dq) && b == b'\\' {
            escape = true;
            out.push(b as char);
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if !in_sq
            && !in_dq
            && (b == b'"' || b == b'\'')
            && i + 2 < bytes.len()
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            in_triple = Some(b);
            i += 3;
            continue;
        }
        if !in_dq && b == b'\'' {
            in_sq = !in_sq;
        } else if !in_sq && b == b'"' {
            in_dq = !in_dq;
        }
        if b == b'\n' {
            in_sq = false;
            in_dq = false;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

pub(super) fn iter_py_logical_statements(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 1usize;
    let mut paren_depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    let mut in_triple: Option<char> = None;
    let mut escape = false;
    let mut line_cont = false;
    let mut line_no = 1usize;
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        if let Some(q) = in_triple {
            if ch == '\\' && chars.peek().is_some() {
                cur.push(ch);
                cur.push(chars.next().unwrap_or_default());
                continue;
            }
            if ch == q && chars.clone().take(2).collect::<String>() == format!("{q}{q}") {
                cur.push(ch);
                cur.push(chars.next().unwrap_or_default());
                cur.push(chars.next().unwrap_or_default());
                in_triple = None;
                continue;
            }
            if ch == '\n' {
                line_no += 1;
                cur.push(' ');
            } else {
                cur.push(ch);
            }
            continue;
        }
        if escape {
            escape = false;
            if ch == '\n' {
                line_no += 1;
                line_cont = true;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '\\' {
            if in_sq || in_dq {
                escape = true;
                cur.push(ch);
            } else if chars.peek() == Some(&'\n') {
                chars.next();
                line_no += 1;
                line_cont = true;
                cur.push(' ');
            } else if chars.peek() == Some(&'\r') {
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                line_no += 1;
                line_cont = true;
                cur.push(' ');
            } else {
                cur.push(ch);
            }
            continue;
        }
        if !in_sq && !in_dq && ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    line_no += 1;
                    break;
                }
            }
            if paren_depth == 0 && !line_cont {
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    out.push((start_line, trimmed));
                }
                cur.clear();
                start_line = line_no;
            } else {
                cur.push(' ');
            }
            line_cont = false;
            continue;
        }
        if !in_sq && !in_dq && (ch == '"' || ch == '\'') {
            let mut look = chars.clone();
            if look.next() == Some(ch) && look.next() == Some(ch) {
                cur.push(ch);
                cur.push(chars.next().unwrap_or_default());
                cur.push(chars.next().unwrap_or_default());
                in_triple = Some(ch);
                continue;
            }
        }
        if !in_dq && ch == '\'' {
            in_sq = !in_sq;
        } else if !in_sq && ch == '"' {
            in_dq = !in_dq;
        } else if !in_sq && !in_dq {
            match ch {
                '(' | '[' | '{' => paren_depth += 1,
                ')' | ']' | '}' => paren_depth = paren_depth.saturating_sub(1),
                _ => {}
            }
        }
        if ch == '\n' {
            in_sq = false;
            in_dq = false;
            line_no += 1;
            if paren_depth == 0 && !line_cont {
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    out.push((start_line, trimmed));
                }
                cur.clear();
                start_line = line_no;
            } else {
                cur.push(' ');
            }
            line_cont = false;
            continue;
        }
        if cur.is_empty() && ch.is_whitespace() {
            continue;
        }
        cur.push(ch);
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        out.push((start_line, trimmed));
    }
    out
}

pub(super) fn compact_py_stmt(stmt: &str) -> String {
    let mut s = stmt.to_string();
    while s.contains(" .") || s.contains(". ") || s.contains(" (") {
        let next = s.replace(" .", ".").replace(". ", ".").replace(" (", "(");
        if next == s {
            break;
        }
        s = next;
    }
    s
}
