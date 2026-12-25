//! Pure-`std` comment-and-string-stripped Rust lexical token stream.
//!
//! First principles: static TCB scanning MUST operate on real Rust tokens, never
//! raw line regexes. Tokens inside `//` comments, nested `/* /* */ */` block
//! comments, `"..."` strings, raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`),
//! byte/C strings, or char literals cannot execute and MUST NOT trigger false-
//! positive axioms. Valid `// SAFETY: <justification>` comments are indexed
//! separately so adjacent `unsafe` sites bind to human soundness invariants.

use std::collections::{BTreeMap, BTreeSet};

/// Classification of one lexical token emitted outside comments and strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    StringLit,
    Number,
    ColonColon,
    Arrow,
    FatArrow,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Semi,
    Comma,
    Hash,
    Bang,
    Star,
    Dot,
    Eq,
    Other,
}

/// One Rust source token with 1-indexed line and column coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustToken {
    pub kind: TokenKind,
    pub text: String,
    pub line: usize,
    pub col: usize,
}

impl RustToken {
    /// Returns the identifier text with any leading `r#` raw-identifier prefix stripped.
    /// Use for non-keyword identifier/attribute/macro/symbol matching; use
    /// [`Self::is_keyword`] when matching Rust keywords so `r#unsafe` / `r#extern`
    /// decoys remain non-keyword identifiers.
    pub fn ident_name(&self) -> &str {
        self.text.strip_prefix("r#").unwrap_or(&self.text)
    }

    /// Returns `true` strictly when this token is an unescaped Rust keyword (never `r#<kw>`).
    pub fn is_keyword(&self, kw: &str) -> bool {
        self.kind == TokenKind::Ident && self.text == kw
    }
}

/// Comment-and-string-stripped Rust token stream with line table and `// SAFETY:` map.
#[derive(Debug, Clone)]
pub struct RustTokenStream {
    tokens: Vec<RustToken>,
    lines: Vec<String>,
    safety_lines: BTreeSet<usize>,
    comment_only_lines: BTreeSet<usize>,
    attr_lines: BTreeSet<usize>,
}

impl RustTokenStream {
    /// Lexes `source` into stripped tokens while recording raw lines, comment
    /// lines, attribute lines, and valid `// SAFETY:` invariant comments.
    pub fn parse(source: &str) -> Self {
        let lines = source
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();
        let mut st = LexState::default();
        lex_source(source, &mut st);
        let comment_only_lines: BTreeSet<usize> = st
            .commented_lines
            .difference(&st.code_lines)
            .copied()
            .collect();
        let safety_lines = compute_safety_lines(&st.line_comments, &comment_only_lines);
        let attr_lines = compute_attr_lines(&st.tokens);
        Self {
            tokens: st.tokens,
            lines,
            safety_lines,
            comment_only_lines,
            attr_lines,
        }
    }

    /// Returns the ordered slice of code tokens outside comments and string bodies.
    pub fn tokens(&self) -> &[RustToken] {
        &self.tokens
    }

    /// Returns the exact raw text (without trailing `\r`/`\n`) for 1-indexed `line`.
    pub fn line_text(&self, line: usize) -> &str {
        line.checked_sub(1)
            .and_then(|i| self.lines.get(i))
            .map_or("", String::as_str)
    }

    /// Returns `true` when `target_line` carries an inline or immediately adjacent
    /// preceding `// SAFETY: <non-empty justification>` comment without crossing
    /// blank lines or unrelated executable statements.
    pub fn has_safety_comment_for(&self, target_line: usize) -> bool {
        if target_line == 0 {
            return false;
        }
        if self.safety_lines.contains(&target_line) {
            return true;
        }
        let mut line = target_line - 1;
        while line >= 1 {
            if self.safety_lines.contains(&line) {
                return true;
            }
            if !self.comment_only_lines.contains(&line) && !self.attr_lines.contains(&line) {
                break;
            }
            line -= 1;
        }
        false
    }

    /// Returns `true` when the opening comment block strictly inside a multi-line
    /// `unsafe { ... }` block (`open_line < line < close_line`) contains a valid
    /// `// SAFETY: <non-empty>` comment before any executable statement.
    pub fn has_inner_safety_comment_between(&self, open_line: usize, close_line: usize) -> bool {
        let mut line = open_line + 1;
        while line < close_line && line <= self.lines.len() {
            if self.safety_lines.contains(&line) {
                return true;
            }
            if !self.comment_only_lines.contains(&line) {
                break;
            }
            line += 1;
        }
        false
    }

    /// Finds the matching closing delimiter (`}`, `)`, `]`) index for `open_idx`.
    pub fn matching_delimiter(&self, open_idx: usize) -> Option<usize> {
        let open = self.tokens.get(open_idx)?.kind;
        let close = match open {
            TokenKind::LBrace => TokenKind::RBrace,
            TokenKind::LParen => TokenKind::RParen,
            TokenKind::LBracket => TokenKind::RBracket,
            _ => return None,
        };
        let mut depth = 0usize;
        for (idx, tok) in self.tokens.iter().enumerate().skip(open_idx) {
            depth = match tok.kind {
                k if k == open => depth + 1,
                k if k == close => depth - 1,
                _ => depth,
            };
            if depth == 0 {
                return Some(idx);
            }
        }
        None
    }

    /// Returns `(macro_name, open_delim_idx, close_delim_idx)` for every
    /// `macro_rules! <name> { ... }` (or `(...)` / `[...]`) definition.
    pub fn macro_rules_spans(&self) -> Vec<(String, usize, usize)> {
        let mut spans = Vec::new();
        let toks = &self.tokens;
        let mut i = 0usize;
        while i + 3 < toks.len() {
            let is_mr = toks[i].kind == TokenKind::Ident
                && toks[i].text == "macro_rules"
                && toks[i + 1].kind == TokenKind::Bang
                && toks[i + 2].kind == TokenKind::Ident
                && matches!(
                    toks[i + 3].kind,
                    TokenKind::LBrace | TokenKind::LParen | TokenKind::LBracket
                );
            if is_mr {
                if let Some(close) = self.matching_delimiter(i + 3) {
                    spans.push((toks[i + 2].ident_name().to_string(), i + 3, close));
                    i = close + 1;
                    continue;
                }
            }
            i += 1;
        }
        spans
    }
}

#[derive(Default)]
struct LexState {
    tokens: Vec<RustToken>,
    line_comments: BTreeMap<usize, String>,
    code_lines: BTreeSet<usize>,
    commented_lines: BTreeSet<usize>,
}

impl LexState {
    fn push(&mut self, kind: TokenKind, text: String, line: usize, col: usize) {
        self.code_lines.insert(line);
        self.tokens.push(RustToken {
            kind,
            text,
            line,
            col,
        });
    }
}

fn lex_source(src: &str, st: &mut LexState) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let (mut i, mut line, mut col) = (0usize, 1usize, 1usize);

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            (line, col, i) = (line + 1, 1, i + 1);
        } else if b.is_ascii_whitespace() {
            (col, i) = (col + 1, i + 1);
        } else if bytes.get(i..i + 3) == Some(&[0xEF, 0xBB, 0xBF]) {
            i += 3;
        } else if bytes.get(i..i + 2) == Some(b"//") {
            st.commented_lines.insert(line);
            let start = i + 2;
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            st.line_comments
                .entry(line)
                .or_default()
                .push_str(src[start..i].trim_end_matches('\r'));
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            let (sl, bs) = (line, i + 2);
            (i, line, col) = skip_block_comment(bytes, i, line, col);
            st.commented_lines.extend(sl..=line);
            let be = i.saturating_sub(2).max(bs).min(len);
            if let Some(first) = src
                .get(bs..be)
                .and_then(|s| s.lines().next())
                .map(str::trim)
            {
                if first.starts_with("SAFETY:") {
                    st.line_comments.entry(sl).or_default().push_str(first);
                }
            }
        } else if let Some((ni, nl, nc, content)) = try_skip_raw_string(src, bytes, i, line, col) {
            st.push(TokenKind::StringLit, content, line, col);
            (i, line, col) = (ni, nl, nc);
        } else if b == b'"' || ((b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'"')) {
            let q = i + usize::from(b != b'"');
            let (ni, nl, nc, content) = skip_quoted_string(src, bytes, q, line, col);
            st.push(TokenKind::StringLit, content, line, col);
            (i, line, col) = (ni, nl, nc);
        } else if let Some(ni) = try_lex_char_or_word(src, bytes, i, line, col, st) {
            col += ni - i;
            i = ni;
        } else if let Some((kind, lit)) = match bytes.get(i..i + 2) {
            Some(b"::") => Some((TokenKind::ColonColon, "::")),
            Some(b"->") => Some((TokenKind::Arrow, "->")),
            Some(b"=>") => Some((TokenKind::FatArrow, "=>")),
            _ => None,
        } {
            st.push(kind, lit.into(), line, col);
            (i, col) = (i + 2, col + 2);
        } else {
            let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
            st.push(single_punct_kind(b), src[i..i + ch_len].into(), line, col);
            (i, col) = (i + ch_len, col + 1);
        }
    }
}

fn single_punct_kind(b: u8) -> TokenKind {
    match b {
        b'{' => TokenKind::LBrace,
        b'}' => TokenKind::RBrace,
        b'(' => TokenKind::LParen,
        b')' => TokenKind::RParen,
        b'[' => TokenKind::LBracket,
        b']' => TokenKind::RBracket,
        b';' => TokenKind::Semi,
        b',' => TokenKind::Comma,
        b'#' => TokenKind::Hash,
        b'!' => TokenKind::Bang,
        b'*' => TokenKind::Star,
        b'.' => TokenKind::Dot,
        b'=' => TokenKind::Eq,
        _ => TokenKind::Other,
    }
}

fn scan_ident_tail(bytes: &[u8], mut j: usize) -> usize {
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    j
}

fn try_lex_char_or_word(
    src: &str,
    bytes: &[u8],
    i: usize,
    line: usize,
    col: usize,
    st: &mut LexState,
) -> Option<usize> {
    let b = bytes[i];
    if b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
        let ni = try_skip_char_literal(bytes, i + 1)?;
        st.push(TokenKind::Other, "'c'".into(), line, col);
        return Some(ni);
    }
    if b == b'\'' {
        if let Some(ni) = try_skip_char_literal(bytes, i) {
            st.push(TokenKind::Other, "'c'".into(), line, col);
            return Some(ni);
        }
        let j = scan_ident_tail(bytes, i + 1);
        st.push(TokenKind::Other, src[i..j].into(), line, col);
        return Some(j);
    }
    if b == b'r'
        && bytes.get(i + 1) == Some(&b'#')
        && bytes
            .get(i + 2)
            .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
    {
        let j = scan_ident_tail(bytes, i + 3);
        st.push(TokenKind::Ident, src[i..j].into(), line, col);
        return Some(j);
    }
    if b.is_ascii_alphabetic() || b == b'_' || b.is_ascii_digit() {
        let kind = if b.is_ascii_digit() {
            TokenKind::Number
        } else {
            TokenKind::Ident
        };
        let j = scan_ident_tail(bytes, i + 1);
        st.push(kind, src[i..j].into(), line, col);
        return Some(j);
    }
    None
}

fn skip_block_comment(
    bytes: &[u8],
    start: usize,
    mut line: usize,
    mut col: usize,
) -> (usize, usize, usize) {
    let (mut i, mut depth) = (start + 2, 1usize);
    col += 2;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'\n' {
            (line, col, i) = (line + 1, 1, i + 1);
        } else if bytes.get(i..i + 2) == Some(b"/*") {
            (depth, i, col) = (depth + 1, i + 2, col + 2);
        } else if bytes.get(i..i + 2) == Some(b"*/") {
            (depth, i, col) = (depth - 1, i + 2, col + 2);
        } else {
            (i, col) = (i + 1, col + 1);
        }
    }
    (i, line, col)
}

fn skip_quoted_string(
    src: &str,
    bytes: &[u8],
    quote_pos: usize,
    mut line: usize,
    mut col: usize,
) -> (usize, usize, usize, String) {
    let (mut i, start) = (quote_pos + 1, quote_pos + 1);
    col += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            (line, col) = if bytes.get(i + 1) == Some(&b'\n') {
                (line + 1, 1)
            } else {
                (line, col + 2)
            };
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == b'\n' {
            (line, col, i) = (line + 1, 1, i + 1);
        } else if bytes[i] == b'"' {
            return (i + 1, line, col + 1, truncate_lit(&src[start..i]));
        } else {
            (i, col) = (i + 1, col + 1);
        }
    }
    (bytes.len(), line, col, String::new())
}

fn try_skip_raw_string(
    src: &str,
    bytes: &[u8],
    start: usize,
    mut line: usize,
    mut col: usize,
) -> Option<(usize, usize, usize, String)> {
    let mut i = start + usize::from(matches!(bytes.get(start), Some(b'b' | b'c')));
    if bytes.get(i) != Some(&b'r') {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while bytes.get(i) == Some(&b'#') {
        hashes += 1;
        i += 1;
    }
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    let content_start = i;
    col += i - start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            (line, col, i) = (line + 1, 1, i + 1);
        } else if bytes[i] == b'"' && (0..hashes).all(|k| bytes.get(i + 1 + k) == Some(&b'#')) {
            return Some((
                i + 1 + hashes,
                line,
                col + 1 + hashes,
                truncate_lit(&src[content_start..i]),
            ));
        } else {
            (i, col) = (i + 1, col + 1);
        }
    }
    Some((bytes.len(), line, col, String::new()))
}

fn try_skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if start + 2 >= bytes.len() || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        for (idx, &b) in bytes.iter().enumerate().skip(start + 3).take(11) {
            if b == b'\'' {
                return Some(idx + 1);
            }
            if b == b'\n' {
                return None;
            }
        }
        return None;
    }
    let ch = std::str::from_utf8(&bytes[start + 1..])
        .ok()?
        .chars()
        .next()?;
    let end = start + 1 + ch.len_utf8();
    (ch != '\n' && bytes.get(end) == Some(&b'\'')).then_some(end + 1)
}

fn truncate_lit(raw: &str) -> String {
    let mut end = raw.len().min(512);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].into()
}

fn compute_safety_lines(
    line_comments: &BTreeMap<usize, String>,
    comment_only_lines: &BTreeSet<usize>,
) -> BTreeSet<usize> {
    line_comments
        .iter()
        .filter_map(|(&line, raw)| {
            let after = raw.trim_start_matches('/').trim().strip_prefix("SAFETY:")?;
            let ok = !after.trim().is_empty()
                || (comment_only_lines.contains(&(line + 1))
                    && line_comments
                        .get(&(line + 1))
                        .is_some_and(|c| !c.trim_start_matches('/').trim().is_empty()));
            ok.then_some(line)
        })
        .collect()
}

fn compute_attr_lines(tokens: &[RustToken]) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if tokens[i].kind == TokenKind::Hash {
            let b_idx = i + 1 + usize::from(tokens[i + 1].kind == TokenKind::Bang);
            if tokens.get(b_idx).map(|t| t.kind) == Some(TokenKind::LBracket) {
                let (sl, mut depth, mut j, mut el) =
                    (tokens[i].line, 0usize, b_idx, tokens[i].line);
                while j < tokens.len() {
                    el = tokens[j].line;
                    depth = match tokens[j].kind {
                        TokenKind::LBracket => depth + 1,
                        TokenKind::RBracket => depth - 1,
                        _ => depth,
                    };
                    if depth == 0 {
                        break;
                    }
                    j += 1;
                }
                out.extend(sl..=el);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}
