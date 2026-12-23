#[derive(Default)]
struct QuoteState {
    in_sq: bool,
    in_dq: bool,
    escape: bool,
}

impl QuoteState {
    fn in_quote(&self) -> bool {
        self.in_sq || self.in_dq
    }

    fn reset_line(&mut self) {
        self.in_sq = false;
        self.in_dq = false;
    }

    fn toggle_quote_byte(&mut self, b: u8) {
        if !self.in_dq && b == b'\'' {
            self.in_sq = !self.in_sq;
        } else if !self.in_sq && b == b'"' {
            self.in_dq = !self.in_dq;
        }
    }

    fn toggle_quote_char(&mut self, ch: char) {
        if !self.in_dq && ch == '\'' {
            self.in_sq = !self.in_sq;
        } else if !self.in_sq && ch == '"' {
            self.in_dq = !self.in_dq;
        }
    }

    fn step_line_byte(&mut self, b: u8) -> bool {
        if self.escape {
            self.escape = false;
            return false;
        }
        if self.in_quote() && b == b'\\' {
            self.escape = true;
            return false;
        }
        if !self.in_quote() && b == b'#' {
            return true;
        }
        self.toggle_quote_byte(b);
        false
    }
}

pub(super) fn strip_py_line_comment(line: &str) -> &str {
    let mut state = QuoteState::default();
    for (i, &b) in line.as_bytes().iter().enumerate() {
        if state.step_line_byte(b) {
            return &line[..i];
        }
    }
    line
}

struct ByteCommentStripper<'a> {
    bytes: &'a [u8],
    out: String,
    i: usize,
    quotes: QuoteState,
    in_triple: Option<u8>,
}

impl<'a> ByteCommentStripper<'a> {
    fn new(content: &'a str) -> Self {
        Self {
            bytes: content.as_bytes(),
            out: String::with_capacity(content.len()),
            i: 0,
            quotes: QuoteState::default(),
            in_triple: None,
        }
    }

    fn is_triple_at(bytes: &[u8], i: usize, q: u8) -> bool {
        i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q
    }

    fn skip_comment_line(&mut self) {
        while self.i < self.bytes.len() && self.bytes[self.i] != b'\n' {
            self.i += 1;
        }
    }

    fn step_triple(&mut self, b: u8, q: u8) {
        if b == b'\\' && self.i + 1 < self.bytes.len() {
            self.i += 2;
            return;
        }
        if b == q && Self::is_triple_at(self.bytes, self.i, q) {
            self.in_triple = None;
            self.i += 3;
            return;
        }
        if b == b'\n' {
            self.out.push('\n');
        }
        self.i += 1;
    }

    fn try_enter_triple(&mut self, b: u8) -> bool {
        if !self.quotes.in_quote()
            && (b == b'"' || b == b'\'')
            && Self::is_triple_at(self.bytes, self.i, b)
        {
            self.in_triple = Some(b);
            self.i += 3;
            return true;
        }
        false
    }

    fn step_normal(&mut self, b: u8) {
        if self.quotes.escape {
            self.quotes.escape = false;
            self.out.push(b as char);
            self.i += 1;
            return;
        }
        if self.quotes.in_quote() && b == b'\\' {
            self.quotes.escape = true;
            self.out.push(b as char);
            self.i += 1;
            return;
        }
        if !self.quotes.in_quote() && b == b'#' {
            self.skip_comment_line();
            return;
        }
        if self.try_enter_triple(b) {
            return;
        }
        self.quotes.toggle_quote_byte(b);
        if b == b'\n' {
            self.quotes.reset_line();
        }
        self.out.push(b as char);
        self.i += 1;
    }
}

pub(super) fn strip_py_comments(content: &str) -> String {
    let mut stripper = ByteCommentStripper::new(content);
    while stripper.i < stripper.bytes.len() {
        let b = stripper.bytes[stripper.i];
        if let Some(q) = stripper.in_triple {
            stripper.step_triple(b, q);
        } else {
            stripper.step_normal(b);
        }
    }
    stripper.out
}

struct LogicalStmtCtx<'a> {
    out: &'a mut Vec<(usize, String)>,
    cur: &'a mut String,
    start_line: &'a mut usize,
    paren_depth: &'a mut usize,
    quotes: &'a mut QuoteState,
    in_triple: &'a mut Option<char>,
    line_cont: &'a mut bool,
    line_no: &'a mut usize,
}

impl LogicalStmtCtx<'_> {
    fn flush(&mut self) {
        let trimmed = self.cur.trim().to_string();
        if !trimmed.is_empty() {
            self.out.push((*self.start_line, trimmed));
        }
        self.cur.clear();
        *self.start_line = *self.line_no;
    }

    fn finish_line_boundary(&mut self) {
        if *self.paren_depth == 0 && !*self.line_cont {
            self.flush();
        } else {
            self.cur.push(' ');
        }
        *self.line_cont = false;
    }

    fn is_triple_ahead(chars: &std::iter::Peekable<std::str::Chars<'_>>, q: char) -> bool {
        let mut look = chars.clone();
        look.next() == Some(q) && look.next() == Some(q)
    }

    fn step_triple(
        &mut self,
        ch: char,
        q: char,
        chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    ) {
        if ch == '\\' && chars.peek().is_some() {
            self.cur.push(ch);
            self.cur.push(chars.next().unwrap_or_default());
            return;
        }
        if ch == q && Self::is_triple_ahead(chars, q) {
            self.cur.push(ch);
            self.cur.push(chars.next().unwrap_or_default());
            self.cur.push(chars.next().unwrap_or_default());
            *self.in_triple = None;
            return;
        }
        if ch == '\n' {
            *self.line_no += 1;
            self.cur.push(' ');
        } else {
            self.cur.push(ch);
        }
    }

    fn step_escape(&mut self, ch: char) {
        self.quotes.escape = false;
        if ch == '\n' {
            *self.line_no += 1;
            *self.line_cont = true;
        } else {
            self.cur.push(ch);
        }
    }

    fn consume_line_cont(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> bool {
        match chars.peek() {
            Some(&'\n') => {
                chars.next();
                *self.line_no += 1;
                *self.line_cont = true;
                self.cur.push(' ');
                true
            }
            Some(&'\r') => {
                chars.next();
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                *self.line_no += 1;
                *self.line_cont = true;
                self.cur.push(' ');
                true
            }
            _ => false,
        }
    }

    fn step_backslash(&mut self, ch: char, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        if self.quotes.in_quote() {
            self.quotes.escape = true;
            self.cur.push(ch);
            return;
        }
        if !self.consume_line_cont(chars) {
            self.cur.push(ch);
        }
    }

    fn step_comment(&mut self, chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
        for c in chars.by_ref() {
            if c == '\n' {
                *self.line_no += 1;
                break;
            }
        }
        self.finish_line_boundary();
    }

    fn try_enter_triple(
        &mut self,
        ch: char,
        chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    ) -> bool {
        if (ch == '"' || ch == '\'') && Self::is_triple_ahead(chars, ch) {
            self.cur.push(ch);
            self.cur.push(chars.next().unwrap_or_default());
            self.cur.push(chars.next().unwrap_or_default());
            *self.in_triple = Some(ch);
            return true;
        }
        false
    }

    fn step_special(
        &mut self,
        ch: char,
        chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    ) -> bool {
        if self.quotes.escape {
            self.step_escape(ch);
            return true;
        }
        if ch == '\\' {
            self.step_backslash(ch, chars);
            return true;
        }
        if !self.quotes.in_quote() && ch == '#' {
            self.step_comment(chars);
            return true;
        }
        !self.quotes.in_quote() && self.try_enter_triple(ch, chars)
    }

    fn update_delimiters(&mut self, ch: char) {
        if !self.quotes.in_quote() {
            match ch {
                '(' | '[' | '{' => *self.paren_depth += 1,
                ')' | ']' | '}' => *self.paren_depth = self.paren_depth.saturating_sub(1),
                _ => {}
            }
        }
        self.quotes.toggle_quote_char(ch);
    }
}

pub(super) fn iter_py_logical_statements(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start_line = 1usize;
    let mut paren_depth = 0usize;
    let mut quotes = QuoteState::default();
    let mut in_triple: Option<char> = None;
    let mut line_cont = false;
    let mut line_no = 1usize;
    let mut chars = content.chars().peekable();
    while let Some(ch) = chars.next() {
        let mut ctx = LogicalStmtCtx {
            out: &mut out,
            cur: &mut cur,
            start_line: &mut start_line,
            paren_depth: &mut paren_depth,
            quotes: &mut quotes,
            in_triple: &mut in_triple,
            line_cont: &mut line_cont,
            line_no: &mut line_no,
        };
        if let Some(q) = *ctx.in_triple {
            ctx.step_triple(ch, q, &mut chars);
            continue;
        }
        if ctx.step_special(ch, &mut chars) {
            continue;
        }
        ctx.update_delimiters(ch);
        if ch == '\n' {
            ctx.quotes.reset_line();
            *ctx.line_no += 1;
            if *ctx.paren_depth == 0 && !*ctx.line_cont {
                ctx.flush();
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
