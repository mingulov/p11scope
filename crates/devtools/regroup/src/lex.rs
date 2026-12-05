//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Full-fidelity Rust lexing on `rustc_lexer` (the compiler's own lexer).
//!
//! Every byte of the input gets a class: code, opaque (strings, chars,
//! comments, shebang, unrecognized bytes), or whitespace. Token ranges
//! are exact, multi-line tokens keep their state across lines, and the
//! token lengths always sum to the input length (a coverage failure
//! degrades to all-opaque, which fails every proof closed).
//!
//! All Rust lexical decisions in this crate go through this module:
//! no hand-written string/comment scanning anywhere else.

use rustc_lexer::TokenKind;

/// Per-byte class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Ordinary code (idents, keywords, numbers, punctuation, lifetimes).
    Code,
    /// String, char, comment, shebang, or unrecognized bytes: never
    /// rewritten, never used as proof anchors; differences here refuse.
    Opaque,
    /// Whitespace between tokens.
    Space,
}

/// One lexer token with absolute byte offsets (`start..end`).
#[derive(Debug, Clone, Copy)]
pub struct LexToken {
    /// The `rustc_lexer` token kind.
    pub kind: TokenKind,
    /// Absolute byte offset of the first byte.
    pub start: usize,
    /// Absolute byte offset one past the last byte.
    pub end: usize,
}

/// A lexed source text: per-byte classes, token ranges, line starts.
#[derive(Debug, Clone)]
pub struct Lexed {
    /// Class per byte of the input.
    classes: Vec<Class>,
    /// Tokens in order; ranges tile the input exactly.
    tokens: Vec<LexToken>,
    /// Byte offset where each 1-based line starts.
    line_starts: Vec<usize>,
}

/// Lex `text` with `rustc_lexer`. Total: any `&str` lexes; bytes the
/// lexer cannot classify (or a coverage failure, which never happens)
/// become [`Class::Opaque`].
pub fn lex(text: &str) -> Lexed {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        // `tokenize` panics on empty input; nothing to classify.
        return Lexed {
            classes: Vec::new(),
            tokens: Vec::new(),
            line_starts: vec![0],
        };
    }
    let mut classes = vec![Class::Code; bytes.len()];
    let mut tokens = Vec::new();
    let mut offset = 0usize;
    let mut covered = true;
    for token in rustc_lexer::tokenize(text) {
        let len = token.len as usize;
        let end = offset + len;
        if end > bytes.len() {
            covered = false;
            break;
        }
        let class = classify(token.kind);
        classes[offset..end].fill(class);
        tokens.push(LexToken {
            kind: token.kind,
            start: offset,
            end,
        });
        offset = end;
    }
    if offset != bytes.len() {
        covered = false;
    }
    if !covered {
        // Fail closed: without exact coverage no byte is provable code.
        classes.fill(Class::Opaque);
        tokens.clear();
    }
    // A leading shebang (`#!...`, not an inner attribute) is opaque:
    // it can name paths that look like member accesses.
    if covered
        && let Some(shebang) = rustc_lexer::strip_shebang(text)
    {
        // Through the end of line 1 (terminator included).
        let end = bytes
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |at| at + 1);
        for class in classes.iter_mut().take(end.max(shebang)) {
            *class = Class::Opaque;
        }
    }
    let mut line_starts = vec![0];
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            line_starts.push(index + 1);
        }
    }
    Lexed {
        classes,
        tokens,
        line_starts,
    }
}

/// Map a token kind to its byte class.
fn classify(kind: TokenKind) -> Class {
    match kind {
        TokenKind::Whitespace => Class::Space,
        TokenKind::LineComment { .. } | TokenKind::BlockComment { .. } => Class::Opaque,
        TokenKind::Literal { kind, .. } => {
            use rustc_lexer::LiteralKind;
            match kind {
                LiteralKind::Int { .. } | LiteralKind::Float { .. } => Class::Code,
                _ => Class::Opaque,
            }
        }
        // Idents, lifetimes, punctuation, and anything else structural
        // are code; unrecognized bytes are opaque (fail closed).
        TokenKind::Unknown => Class::Opaque,
        _ => Class::Code,
    }
}

impl Lexed {
    /// Class of the byte at `offset`; out-of-range reads as opaque.
    pub fn class_at(&self, offset: usize) -> Class {
        self.classes.get(offset).copied().unwrap_or(Class::Opaque)
    }

    /// True when every byte in `start..end` is code (empty ranges fail).
    pub fn is_code_range(&self, start: usize, end: usize) -> bool {
        if start >= end || end > self.classes.len() {
            return false;
        }
        self.classes[start..end]
            .iter()
            .all(|class| *class == Class::Code)
    }

    /// True when some byte in `start..end` is opaque.
    pub fn has_opaque(&self, start: usize, end: usize) -> bool {
        if start >= end {
            return true;
        }
        let end = end.min(self.classes.len());
        let start = start.min(end);
        self.classes[start..end]
            .iter()
            .any(|class| *class == Class::Opaque)
    }

    /// All tokens in order.
    pub fn tokens(&self) -> &[LexToken] {
        &self.tokens
    }

    /// Per-byte classes in input order.
    pub fn classes(&self) -> &[Class] {
        &self.classes
    }

    /// Byte offset where 1-based `line` starts (`None` past the end).
    pub fn line_start(&self, line: usize) -> Option<usize> {
        if line == 0 {
            return None;
        }
        self.line_starts.get(line - 1).copied()
    }

    /// Number of lines (as `split_inclusive('\n')` counts them).
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// 1-based line number holding `offset` (clamped into range).
    pub fn line_of(&self, offset: usize) -> usize {
        match self.line_starts.binary_search(&offset) {
            Ok(line) => line + 1,
            Err(line) => line.max(1),
        }
    }

    /// Byte range of 1-based `line` including its terminator.
    pub fn line_range(&self, line: usize) -> Option<(usize, usize)> {
        let start = self.line_start(line)?;
        let end = self
            .line_start(line + 1)
            .unwrap_or_else(|| self.classes.len());
        Some((start, end))
    }

    /// True when 1-based `line` holds only whitespace (no code, no
    /// opaque bytes: a blank-looking line inside a multi-line string
    /// or comment is NOT blank).
    pub fn line_is_blank(&self, line: usize) -> bool {
        let Some((start, end)) = self.line_range(line) else {
            return false;
        };
        // The terminator itself is whitespace; an empty range (a line
        // past the content) is not blank.
        if start >= end {
            return false;
        }
        self.classes[start..end]
            .iter()
            .all(|class| *class == Class::Space)
    }

    /// Indices of tokens intersecting 1-based `line` (terminator included).
    pub fn tokens_on_line(&self, line: usize) -> Vec<usize> {
        let Some((start, end)) = self.line_range(line) else {
            return Vec::new();
        };
        // Tokens tile the input in order: binary-search the first
        // overlap, then take while overlapping.
        let from = self.tokens.partition_point(|token| token.end <= start);
        let mut out = Vec::new();
        for (offset, token) in self.tokens.iter().enumerate().skip(from) {
            if token.start >= end {
                break;
            }
            out.push(offset);
        }
        out
    }

    /// The ident token (`Ident` only, not raw idents or lifetimes)
    /// covering `offset`, if any.
    pub fn ident_at(&self, offset: usize) -> Option<&LexToken> {
        self.tokens.iter().find(|token| {
            matches!(token.kind, TokenKind::Ident)
                && token.start <= offset
                && offset < token.end
        })
    }

    /// The ident token ending exactly at `offset`, if any.
    pub fn ident_ending_at(&self, offset: usize) -> Option<&LexToken> {
        self.tokens.iter().find(|token| {
            matches!(token.kind, TokenKind::Ident) && token.end == offset && token.start < offset
        })
    }

    /// Ranges of the string-literal tokens (plain, raw, byte strings;
    /// never chars, numbers, or comments), in order.
    pub fn string_ranges(&self) -> Vec<(usize, usize)> {
        use rustc_lexer::LiteralKind;
        self.tokens
            .iter()
            .filter(|token| {
                matches!(
                    token.kind,
                    TokenKind::Literal {
                        kind: LiteralKind::Str { .. }
                            | LiteralKind::RawStr { .. }
                            | LiteralKind::ByteStr { .. }
                            | LiteralKind::RawByteStr { .. },
                        ..
                    }
                )
            })
            .map(|token| (token.start, token.end))
            .collect()
    }

    /// True when 1-based `line` of `text` opens a `use` item: the
    /// first significant tokens (past whitespace and comments) are
    /// `use`, or `pub` then `use`. Keywords cannot be field names,
    /// so this only matches real imports, never member paths or
    /// comment/string text in disguise.
    pub fn line_opens_use(&self, text: &str, line: usize) -> bool {
        use rustc_lexer::TokenKind;
        let bytes = text.as_bytes();
        let word = |token: &LexToken| &bytes[token.start..token.end];
        let mut significant = self.tokens_on_line(line).into_iter().filter_map(|at| {
            let token = &self.tokens[at];
            match token.kind {
                TokenKind::Whitespace
                | TokenKind::LineComment { .. }
                | TokenKind::BlockComment { .. } => None,
                _ => Some(token),
            }
        });
        let (Some(first), second) = (significant.next(), significant.next()) else {
            return false;
        };
        // Opening tokens must start on this line (not continue onto it).
        let Some((line_start, _)) = self.line_range(line) else {
            return false;
        };
        if first.start < line_start || first.kind != TokenKind::Ident {
            return false;
        }
        if matches!(word(first), b"use") {
            return true;
        }
        if !matches!(word(first), b"pub") {
            return false;
        }
        second.is_some_and(|next| next.kind == TokenKind::Ident && matches!(word(next), b"use"))
    }

    /// Code bytes of 1-based `line` (whitespace kept, comments and
    /// other opaque tokens dropped), for single-item `syn` parses.
    /// `None` when the line number is out of range.
    pub fn code_bytes_on_line(&self, text: &str, line: usize) -> Option<Vec<u8>> {
        let (start, end) = self.line_range(line)?;
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        for token in &self.tokens {
            if token.start >= end || token.end <= start {
                continue;
            }
            let from = token.start.max(start);
            let upto = token.end.min(end);
            let class = classify(token.kind);
            if matches!(class, Class::Code | Class::Space) {
                out.extend_from_slice(&bytes[from..upto]);
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes(text: &str) -> Vec<Class> {
        lex(text).classes.clone()
    }

    #[test]
    fn coverage_is_total() {
        for text in [
            "",
            "\n",
            "fn f() {}\n",
            "let x = \"a\\\"b\"; // c\n/* /* nested */ */ r#\"raw\"# 'a' 'b",
            "#!/usr/bin/env rust-script\nfn main() {}\n",
            "let x = \"unterminated\n",
            "/* unterminated comment",
            "c\"cstr\" b\"bytes\" br\"raw\" 1.5 0xff 'a' &'a str",
        ] {
            let lexed = lex(text);
            let covered: usize = lexed.tokens.iter().map(|token| token.end - token.start).sum();
            assert_eq!(covered, text.len(), "{text:?}");
            assert_eq!(lexed.classes.len(), text.len(), "{text:?}");
        }
    }

    #[test]
    fn strings_and_comments_are_opaque() {
        let text = "let x = \"ta\"; // .ta\n/* .ta */ 'c' 42\n";
        let lexed = lex(text);
        // The `.ta` mentions sit in opaque bytes.
        for (line_no, line) in text.split_inclusive('\n').enumerate() {
            if line.contains(".ta") {
                let (start, _) = lexed.line_range(line_no + 1).expect("range");
                let at = start + line.find(".ta").expect("dot");
                assert_eq!(lexed.class_at(at), Class::Opaque, "line {line_no}");
            }
        }
        // Code stays code.
        let at_let = text.find("let").expect("let");
        assert!(lexed.is_code_range(at_let, at_let + 3));
        assert_eq!(classes(text)[0], Class::Code);
    }

    #[test]
    fn multiline_state_carries() {
        let text = "/* open\nengine.ta\nclose */\nlet s = \"a\nengine.ta\nb\";\n";
        let lexed = lex(text);
        for line in [2, 5] {
            let (start, end) = lexed.line_range(line).expect("range");
            assert!(
                lexed.classes[start..end].iter().all(|c| *c == Class::Opaque),
                "line {line} must be fully opaque"
            );
        }
        assert!(!lexed.line_is_blank(2));
    }

    #[test]
    fn blank_lines_need_all_space() {
        let text = "fn f() {\n   \n\t\n // c\n\n}\n";
        let lexed = lex(text);
        assert!(!lexed.line_is_blank(1));
        assert!(lexed.line_is_blank(2));
        assert!(lexed.line_is_blank(3));
        assert!(!lexed.line_is_blank(4));
        assert!(lexed.line_is_blank(5));
        assert!(!lexed.line_is_blank(6));
    }

    #[test]
    fn shebang_is_opaque() {
        let text = "#!/bin/foo.ta\nfn f() {}\n";
        let lexed = lex(text);
        let (start, end) = lexed.line_range(1).expect("range");
        assert!(
            lexed.classes[start..end].iter().all(|c| *c == Class::Opaque),
            "shebang line must be opaque"
        );
        assert_eq!(lexed.class_at(text.find("fn").expect("fn")), Class::Code);
    }

    #[test]
    fn inner_attr_is_not_shebang() {
        let text = "#![allow(dead_code)]\nfn f() {}\n";
        let lexed = lex(text);
        assert_eq!(lexed.class_at(0), Class::Code);
    }

    #[test]
    fn char_vs_lifetime() {
        // rustc_lexer's own disambiguation, pinned: chars are opaque,
        // lifetimes stay code either way (they hold no dots).
        let text = "let c = 'a';\nfn f(x: &'b str) {}\n";
        let lexed = lex(text);
        let char_at = text.find("'a'").expect("char");
        assert_eq!(lexed.class_at(char_at), Class::Opaque);
        let life_at = text.find("'b").expect("lifetime");
        assert_ne!(lexed.class_at(life_at), Class::Space);
    }

    #[test]
    fn code_bytes_drop_comments() {
        let text = "use self::x::{A}; // trailing\n";
        let lexed = lex(text);
        let code = lexed.code_bytes_on_line(text, 1).expect("code");
        assert_eq!(code, b"use self::x::{A}; \n");
    }

    #[test]
    fn string_ranges_find_all_families() {
        let text = "let a = \"x\";\nlet b = r#\"y\"#;\nlet c = b\"z\";\n// \"not\"\n";
        let lexed = lex(text);
        let ranges = lexed.string_ranges();
        assert_eq!(ranges.len(), 3);
        for (start, end) in &ranges {
            assert!(lexed.is_code_range(*start, *start + 1) == false);
            assert_eq!(lexed.class_at(*start), Class::Opaque);
            let _ = end;
        }
    }

    #[test]
    fn use_openers() {
        let text = "use self::x::{A};\n  pub use y::Z; // c\n  /* c */ use w::W;\n";
        let lexed = lex(text);
        assert!(lexed.line_opens_use(text, 1));
        assert!(lexed.line_opens_use(text, 2));
        assert!(lexed.line_opens_use(text, 3));
        let text = "let user = x;\n// use fake::U;\n\"use ghost::G\";\nuser!();\n";
        let lexed = lex(text);
        for line in 1..=4 {
            assert!(!lexed.line_opens_use(text, line), "line {line}");
        }
        // A continuation line never opens, even after a use above.
        let text = "use a::{\nB,\n};\n";
        let lexed = lex(text);
        assert!(lexed.line_opens_use(text, 1));
        assert!(!lexed.line_opens_use(text, 2));
    }

    #[test]
    fn unknown_bytes_are_opaque() {
        let text = "let x = `tick`;\n";
        let lexed = lex(text);
        let at = text.find('`').expect("tick");
        assert_eq!(lexed.class_at(at), Class::Opaque);
    }
}
