//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/edits.rs

use super::*;

/// Why `self.<comp>` shortening failed: the component sits across a
/// line break with nothing shorten-able after it on its line, and
/// removing it would strand a bare dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrandedDot {
    /// 1-based line of `self` within the rewritten text.
    pub line: usize,
}

/// Rewrite `self.<comp>.` to `self.` and whole-value `self.<comp>`
/// to `self` in `text` (a method body), matching code tokens only. A
/// `self` whose line ends before a next line opening with `.<comp>`
/// shortens on the next line. Occurrences inside strings or comments
/// are inert (opaque bytes are never matched) and need no
/// disqualification. Returns the rewritten text and the rewrite
/// count, or [`StrandedDot`] when shortening is unrepresentable.
pub fn rewrite_self_prefix(text: &str, comp: &str) -> Result<(String, usize), StrandedDot> {
    use rustc_lexer::TokenKind;
    let lex = crate::lex::lex(text);
    let tokens = lex.tokens();
    let bytes = text.as_bytes();
    // Token index -> is the gap AFTER it empty / newline-free ws.
    let mut removals: Vec<(usize, usize)> = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token.kind != TokenKind::Ident || &bytes[token.start..token.end] != b"self" {
            index += 1;
            continue;
        }
        // Next, `.`: adjacent (same line) or across one
        // whitespace token holding exactly one newline (split
        // chain: `self` at end of line, `.comp` opening the next).
        // Same-line whitespace (`self .comp`) never matches.
        let mut at = index + 1;
        let mut cross_line = false;
        if tokens.get(at).is_some_and(|next| {
            matches!(next.kind, TokenKind::Whitespace)
                && bytes[next.start..next.end]
                    .iter()
                    .filter(|byte| **byte == b'\n')
                    .count()
                    == 1
        }) {
            cross_line = true;
            at += 1;
        }
        let Some(dot) = tokens.get(at) else {
            index += 1;
            continue;
        };
        if dot.kind != TokenKind::Dot {
            index += 1;
            continue;
        }
        // `comp` must follow the dot adjacently.
        let Some(comp_token) = tokens.get(at + 1) else {
            index += 1;
            continue;
        };
        if comp_token.kind != TokenKind::Ident
            || &bytes[comp_token.start..comp_token.end] != comp.as_bytes()
            || comp_token.start != dot.end
        {
            index += 1;
            continue;
        }
        // Trailing dot (adjacent) shortens `comp.`; otherwise the
        // name must end at a word boundary for whole-value shorten.
        let after = tokens.get(at + 2);
        if after.is_some_and(|next| next.kind == TokenKind::Dot && next.start == comp_token.end) {
            let dot2 = &tokens[at + 2];
            // Cross-line with the rest past this line strands dot1:
            // look past same-line whitespace at the real rest.
            let mut probe = at + 3;
            while tokens.get(probe).is_some_and(|next| {
                matches!(next.kind, TokenKind::Whitespace)
                    && lex.line_of(next.start) == lex.line_of(dot2.start)
            }) {
                probe += 1;
            }
            let stranded = cross_line
                && tokens
                    .get(probe)
                    .is_none_or(|next| lex.line_of(next.start) != lex.line_of(dot2.start));
            if stranded {
                return Err(StrandedDot {
                    line: lex.line_of(token.start),
                });
            }
            removals.push((comp_token.start, dot2.end));
            index = at + 3;
        } else {
            let boundary = bytes
                .get(comp_token.end)
                .is_none_or(|byte| !is_ident_char(*byte));
            if !boundary {
                index += 1;
                continue;
            }
            if cross_line {
                // Whole `self.<comp>` split across lines: removing
                // the dot would strand it; rustfmt never emits the
                // shorten-able shape here.
                return Err(StrandedDot {
                    line: lex.line_of(token.start),
                });
            }
            removals.push((dot.start, comp_token.end));
            index = at + 2;
        }
    }
    let mut out = bytes.to_vec();
    for (start, end) in removals.iter().rev() {
        out.splice(start..end, []);
    }
    let count = removals.len();
    Ok((String::from_utf8_lossy(&out).into_owned(), count))
}

/// Undo [`rewrite_self_prefix`]: `self.<field>` becomes
/// `self.<comp>.<field>` for field-only names, whole-value `self`
/// becomes `self.<comp>`, and `self.<method>` stays for method-only
/// names. A name in both sets with no `(` lookahead (on the member's
/// own line) is ambiguous. Split chains (`self` at end of line with
/// `.member` opening the next) reinsert after the continuation dot,
/// restoring the original layout. Returns the rewritten text or the
/// 1-based line of the ambiguity.
pub fn unrewrite_self_prefix(
    text: &str,
    comp: &str,
    fields: &BTreeSet<&str>,
    methods: &BTreeSet<&str>,
) -> Result<String, usize> {
    use rustc_lexer::TokenKind;
    let lex = crate::lex::lex(text);
    let tokens = lex.tokens();
    let bytes = text.as_bytes();
    // (offset, text) insertions, applied right to left.
    let mut inserts: Vec<(usize, String)> = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token.kind != TokenKind::Ident || &bytes[token.start..token.end] != b"self" {
            index += 1;
            continue;
        }
        // Optional single-newline whitespace gap, then `.`, then an
        // adjacent member ident: the continuation shape. Anything
        // else is whole-value `self`.
        let mut at = index + 1;
        if tokens.get(at).is_some_and(|next| {
            matches!(next.kind, TokenKind::Whitespace)
                && bytes[next.start..next.end]
                    .iter()
                    .filter(|byte| **byte == b'\n')
                    .count()
                    == 1
        }) {
            at += 1;
        }
        let continuation = tokens
            .get(at)
            .is_some_and(|next| next.kind == TokenKind::Dot)
            && tokens
                .get(at + 1)
                .is_some_and(|next| next.kind == TokenKind::Ident && next.start == tokens[at].end);
        if !continuation {
            inserts.push((token.end, format!(".{comp}")));
            index += 1;
            continue;
        }
        let dot = &tokens[at];
        let member = &tokens[at + 1];
        let name = std::str::from_utf8(&bytes[member.start..member.end]).unwrap_or("");
        let in_fields = fields.contains(name);
        let in_methods = methods.contains(name);
        if in_fields && !in_methods {
            inserts.push((dot.end, format!("{comp}.")));
            index = at + 2;
            continue;
        }
        if !(in_fields && in_methods) {
            // Method-only or unknown: keep.
            index = at + 2;
            continue;
        }
        // Both sets: a `(` on the member's own line (past
        // whitespace) means a method call; anything else is
        // ambiguous.
        let member_line = lex.line_of(member.start);
        let mut probe = at + 2;
        while tokens.get(probe).is_some_and(|next| {
            matches!(next.kind, TokenKind::Whitespace)
                && lex.line_of(next.start) == member_line
                && !bytes[next.start..next.end].contains(&b'\n')
        }) {
            probe += 1;
        }
        let is_call = tokens.get(probe).is_some_and(|next| {
            next.kind == TokenKind::OpenParen && lex.line_of(next.start) == member_line
        });
        if is_call {
            index = at + 2;
            continue;
        }
        return Err(lex.line_of(token.start));
    }
    let mut out = bytes.to_vec();
    inserts.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    for (at, text) in &inserts {
        out.splice(at..at, text.bytes());
    }
    String::from_utf8(out).map_err(|_| usize::MAX)
}
