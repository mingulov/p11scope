//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Token-grounded edits shared by `apply`, `lift` and `verify`.
//!
//! All Rust lexical decisions come from [`crate::lex`] (`rustc_lexer`):
//! this module never scans strings or comments itself. Insertions
//! (`.component` before a field or method) happen only in code bytes;
//! string, char and comment interiors are opaque and pair byte-equal,
//! except inside spec-declared guard literals, whose rewrite is an
//! exact byte recompute shared by all three subcommands.

use std::collections::{BTreeMap, BTreeSet};

use crate::lex::{Class, Lexed};

/// Component -> names whose `.name` sites take a `.component` segment.
#[derive(Debug, Clone, Default)]
pub struct InsertTable<'a> {
    /// Component field name -> moved/lifted member names.
    pub map: BTreeMap<&'a str, BTreeSet<&'a str>>,
}

impl<'a> InsertTable<'a> {
    /// Build from (component, names) pairs.
    pub fn new(pairs: &[(&'a str, &[&'a str])]) -> Self {
        let mut map = BTreeMap::new();
        for (comp, names) in pairs {
            map.insert(*comp, names.iter().copied().collect());
        }
        Self { map }
    }
}

/// True for identifier characters (conservative: Unicode alphanumeric or
/// underscore; p11scope idents are ASCII). A byte class only — run
/// finding, never string/comment interpretation.
pub fn is_ident_char(byte: u8) -> bool {
    byte == b'_' || (byte as char).is_alphanumeric()
}

/// Outcome of pairing one base line with one head line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineCheck {
    /// Byte-equal (terminator included).
    Equal,
    /// Head is base plus `n` (n >= 1) `.component` insertions in code.
    Insertions(usize),
    /// Not explainable by insertions.
    Mismatch,
    /// The first unexplained difference touches opaque bytes (a
    /// string, char or comment interior): refused, precisely blamed.
    Opaque,
}

/// Check that `head` equals `base` plus insertions of `.component`
/// before member names from `table`, in code only. Both sides arrive
/// with their lexer classes (same length as the bytes, terminators
/// included); opaque bytes must pair byte-equal. Comparison is a
/// directional positional zipper, never a net count: identical bytes
/// pair exactly; at a base `.name` (moved name, code, word boundary)
/// the head may carry exactly one `.component` insertion for a
/// component owning that name; anything else is a mismatch or, when
/// the divergence touches opaque bytes, opaque. Pre-existing
/// `.component.name` pairs byte-for-byte on both sides and can never
/// offset a removal, and there is no delete/replace move.
pub fn check_line_pair(
    base: &[u8],
    base_classes: &[Class],
    head: &[u8],
    head_classes: &[Class],
    table: &InsertTable,
) -> LineCheck {
    if base_classes.len() != base.len() || head_classes.len() != head.len() {
        // Caller contract broken: fail closed, never guess classes.
        return LineCheck::Mismatch;
    }
    if base == head {
        // Byte-equal (terminator included): nothing changed, nothing
        // to prove — sound even inside opaque regions.
        return LineCheck::Equal;
    }
    zip_insertions(base, base_classes, head, head_classes, table)
}

/// Pair `base` with `head` byte by byte: `Insertions(n)` for `n`
/// fresh `.component` segments on the head side, `Mismatch` (or
/// `Opaque` at opaque bytes) on any other difference. Both sides
/// must mark code at an insertion; all other bytes must be identical.
fn zip_insertions(
    base: &[u8],
    base_classes: &[Class],
    head: &[u8],
    head_classes: &[Class],
    table: &InsertTable,
) -> LineCheck {
    let mut insertions = 0usize;
    // Dots that already carried an insertion: end-anchoring (a whole
    // paired name, divergence past it) can re-enter the same dot when
    // the head holds extra segments, so a doubled `.comp.comp.name`
    // must refuse here rather than skip twice.
    let mut skipped_dots = BTreeSet::new();
    let mut i = 0;
    let mut j = 0;
    while i < base.len() || j < head.len() {
        if i < base.len() && j < head.len() && base[i] == head[j] {
            i += 1;
            j += 1;
            continue;
        }
        // At a difference the only legal move is a head-side
        // `.component` insertion before a base `.name` the component
        // owns. Anything else (including running out on one side) is
        // a mismatch: no delete, no replace. A divergence at opaque
        // bytes is blamed precisely.
        let Some((dot, resume)) = try_skip_insertion(
            base,
            base_classes,
            head,
            head_classes,
            table,
            &skipped_dots,
            i,
            j,
        ) else {
            let opaque = base_classes.get(i) == Some(&Class::Opaque)
                || head_classes.get(j) == Some(&Class::Opaque);
            return if opaque {
                LineCheck::Opaque
            } else {
                LineCheck::Mismatch
            };
        };
        skipped_dots.insert(dot);
        j = resume;
        insertions += 1;
    }
    if insertions == 0 {
        // Defensive default: the loop exits clean only for equal
        // inputs (handled above), so a zero count never proves.
        LineCheck::Mismatch
    } else {
        LineCheck::Insertions(insertions)
    }
}

/// Skip one `.component` insertion: returns the base dot and the
/// new head offset, or `None`. Eager pairing may have consumed a
/// shared `.name` prefix (`.ta` vs `.trace` share `.t`) or even the
/// whole name (a moved name that prefixes its component, `.prearm`
/// vs `.prearm_watch`), so anchor on the ident run containing or
/// ending at the base offset: find its dot, read the full name, and
/// require the head to carry `.{comp}.` plus that same name from the
/// corresponding position, all code, with word boundaries. At most
/// one insertion per dot (`skipped_dots`): end-anchoring re-enters
/// the same dot on doubled segments, and `apply` never emits those.
fn try_skip_insertion(
    base: &[u8],
    base_classes: &[Class],
    head: &[u8],
    head_classes: &[Class],
    table: &InsertTable,
    skipped_dots: &BTreeSet<usize>,
    i: usize,
    j: usize,
) -> Option<(usize, usize)> {
    // The ident run containing `i` (mid-name divergence) or ending at
    // `i` (B1: the whole name paired, divergence past it).
    let run_start = if i < base.len() && is_ident_char(base[i]) {
        let mut start = i;
        while start > 0 && is_ident_char(base[start - 1]) {
            start -= 1;
        }
        start
    } else if i > 0 && is_ident_char(base[i - 1]) {
        let mut start = i - 1;
        while start > 0 && is_ident_char(base[start - 1]) {
            start -= 1;
        }
        start
    } else {
        return None;
    };
    if run_start == 0 || base[run_start - 1] != b'.' {
        return None;
    }
    let dot = run_start - 1;
    // One insertion per dot: a second `.component` at the same site
    // is a re-application bug, never an honest edit.
    if skipped_dots.contains(&dot) {
        return None;
    }
    let mut end = run_start;
    while end < base.len() && is_ident_char(base[end]) {
        end += 1;
    }
    let name = &base[run_start..end];
    // The dot and the whole name must be lexer code (a run the
    // lexer split — raw idents, lifetimes, non-XID bytes — fails
    // here: the run finder proposes, the lexer disposes).
    if base_classes.get(dot) != Some(&Class::Code)
        || base_classes
            .get(run_start..end)
            .is_none_or(|span| span.iter().any(|class| *class != Class::Code))
    {
        return None;
    }
    // Corresponding head position. (No alignment check: pairing is
    // lockstep between skips, skips record their dots (checked
    // above), and no dot lies strictly inside a name run, so the
    // consumed suffixes always match here by construction.)
    let consumed = i.checked_sub(dot)?;
    let head_dot = j.checked_sub(consumed)?;
    // Note: no "base dot must be unprefixed" check. Re-prefixing
    // (`.comp` before `.comp.name`) is double application, which is
    // still insertion-shaped: it verifies here and fails compiling
    // (the component struct cannot hold a field of its own name, so
    // the inner receiver never resolves). Refusing it here would
    // also refuse honest nested insertions (`x.trace` Engine-typed
    // gaining `.trace.ta`), which compile. Shape is verify's job;
    // receivers are compilation's.
    // Longest component name first: deterministic under table order.
    let mut comps: Vec<(&&str, &BTreeSet<&str>)> = table.map.iter().collect();
    comps.sort_by_key(|(comp, _)| std::cmp::Reverse(comp.len()));
    for (comp, names) in comps {
        if !names.iter().any(|owned| owned.as_bytes() == name) {
            continue;
        }
        let segment = format!(".{comp}.");
        let after = head_dot + segment.len();
        if !head
            .get(head_dot..)
            .is_some_and(|tail| tail.starts_with(segment.as_bytes()))
        {
            continue;
        }
        if !head_classes
            .get(head_dot..after)
            .is_some_and(|span| span.iter().all(|class| *class == Class::Code))
        {
            continue;
        }
        if head.get(after..after + name.len()) != Some(name) {
            continue;
        }
        let head_end = after + name.len();
        if !head_classes
            .get(after..head_end)
            .is_some_and(|span| span.iter().all(|class| *class == Class::Code))
        {
            continue;
        }
        if head
            .get(head_end)
            .is_some_and(|byte| is_ident_char(*byte))
        {
            continue;
        }
        // Resume pairing inside the shared name, at base's offset.
        return Some((dot, after + (i.checked_sub(dot + 1)?)));
    }
    None
}

/// Insert `component.` at `offsets` (byte offsets, span starts) in `text`.
/// Every offset must point at a member name preceded by `.`; the member
/// text is not inspected here (the caller validated the span).
pub fn insert_segments(text: &str, inserts: &[(usize, &str)]) -> Result<String, usize> {
    let bytes = text.as_bytes();
    for (offset, _) in inserts {
        if *offset == 0 || *offset > bytes.len() || bytes[*offset - 1] != b'.' {
            return Err(*offset);
        }
    }
    let mut sorted = inserts.to_vec();
    sorted.sort_by_key(|(offset, _)| std::cmp::Reverse(*offset));
    let mut out = text.as_bytes().to_vec();
    for (offset, comp) in sorted {
        let segment = format!("{comp}.");
        out.splice(offset..offset, segment.bytes());
    }
    String::from_utf8(out).map_err(|_| usize::MAX)
}

/// Byte range of a string token's interior (after the opening quote,
/// before the closing quote/suffix). The token boundaries come from
/// the lexer; this only decodes the token's known shape
/// (`"..."`, `b"..."`, `r"..."`, `r#..."#`, `br...`). Unterminated
/// tokens run to the end. `None` when the shape is unrecognized
/// (never for lexer string tokens: fail closed).
pub(crate) fn token_interior(token: &str) -> Option<(usize, usize)> {
    let bytes = token.as_bytes();
    let quote = bytes.iter().position(|byte| *byte == b'"')?;
    // Hashes between the prefix letter(s) and the opening quote.
    let hashes = bytes[..quote]
        .iter()
        .rev()
        .take_while(|byte| **byte == b'#')
        .count();
    let raw = bytes[..quote].contains(&b'r');
    let start = quote + 1;
    let end = if raw {
        token.len().checked_sub(1 + hashes).filter(|end| *end >= start)?
    } else if token.len() > start && bytes[token.len() - 1] == b'"' {
        token.len() - 1
    } else {
        // Unterminated cooked string: runs to the end.
        token.len()
    };
    (start <= end).then_some((start, end))
}

/// Rewrite `.name` to `.component.name` inside a string-literal
/// token's text for every `(component, names)` pair. Occurrences
/// already of the form `.component.name` are skipped. Returns the
/// rewritten token and the rewrite count. Total: unknown shapes pass
/// through unchanged (the row then proves stale, never rewritten).
pub fn rewrite_guard_token(token: &str, table: &InsertTable) -> (String, usize) {
    let Some((inner_start, inner_end)) = token_interior(token) else {
        return (token.to_string(), 0);
    };
    let mut comps: Vec<(&str, &BTreeSet<&str>)> =
        table.map.iter().map(|(name, set)| (*name, set)).collect();
    comps.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    let bytes = token.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() + 32);
    out.extend_from_slice(&bytes[..inner_start]);
    let mut count = 0;
    let mut i = inner_start;
    while i < inner_end {
        if bytes[i] == b'.' {
            let mut rewritten = false;
            for (comp, names) in &comps {
                for name in names.iter() {
                    let dotted = format!(".{name}");
                    if bytes[i..inner_end].starts_with(dotted.as_bytes())
                        && !bytes
                            .get(i + dotted.len())
                            .is_some_and(|byte| is_ident_char(*byte))
                    {
                        // Skip `.comp.name` (already rewritten).
                        let back = format!(".{comp}");
                        if bytes[..i].ends_with(back.as_bytes()) {
                            continue;
                        }
                        out.extend_from_slice(b".");
                        out.extend_from_slice(comp.as_bytes());
                        out.extend_from_slice(dotted.as_bytes());
                        i += dotted.len();
                        count += 1;
                        rewritten = true;
                        break;
                    }
                }
                if rewritten {
                    break;
                }
            }
            if rewritten {
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out.extend_from_slice(&bytes[inner_end..]);
    (String::from_utf8_lossy(&out).into_owned(), count)
}

/// True when the token's interior already holds `.component.name`
/// for some table pair (a replayed guard row).
pub fn token_names_rewritten(token: &str, table: &InsertTable) -> bool {
    let Some((inner_start, inner_end)) = token_interior(token) else {
        return false;
    };
    let interior = &token.as_bytes()[inner_start..inner_end];
    table.map.iter().any(|(comp, names)| {
        names.iter().any(|name| {
            let needle = format!(".{comp}.{name}");
            interior
                .windows(needle.len())
                .any(|window| window == needle.as_bytes())
        })
    })
}

/// One string literal naming a moved path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringHit {
    /// Absolute byte range of the literal token.
    pub start: usize,
    /// Absolute byte end (exclusive) of the literal token.
    pub end: usize,
    /// 1-based line where the literal starts.
    pub start_line: usize,
}

/// Every string-literal token of the file whose interior holds
/// `.name` (word boundary after) for some `names` entry. Multi-line
/// literals are fully visible: there is no opaque-line discipline
/// anymore. Comments never hit (they name no path).
pub fn string_hits(text: &str, lex: &Lexed, names: &BTreeSet<&str>) -> Vec<StringHit> {
    let mut out = Vec::new();
    if names.is_empty() {
        return out;
    }
    for (start, end) in lex.string_ranges() {
        let token = &text[start..end];
        let Some((inner_start, inner_end)) = token_interior(token) else {
            continue;
        };
        let interior = token.as_bytes()[inner_start..inner_end].to_vec();
        let mut i = 0;
        let mut hit = false;
        while i < interior.len() && !hit {
            if interior[i] != b'.' {
                i += 1;
                continue;
            }
            let mut run = i + 1;
            while run < interior.len() && is_ident_char(interior[run]) {
                run += 1;
            }
            if run > i + 1
                && let Ok(word) = std::str::from_utf8(&interior[i + 1..run])
                && names.contains(word)
            {
                hit = true;
            }
            i = if run > i + 1 { run } else { i + 1 };
        }
        if hit {
            out.push(StringHit {
                start,
                end,
                start_line: lex.line_of(start),
            });
        }
    }
    out
}

/// One rewritten span inside a guard literal: absolute offsets
/// within a single line plus the expected bytes (never holding `\n`).
#[derive(Debug, Clone)]
pub struct GuardSegment {
    /// 1-based line holding the span.
    pub line: usize,
    /// Absolute span start (within the line, terminator excluded).
    pub start: usize,
    /// Absolute span end (exclusive).
    pub end: usize,
    /// Expected bytes for the span.
    pub bytes: Vec<u8>,
}

/// Expected bytes for one guard row: rewritten spans for every
/// literal starting on the row line.
#[derive(Debug, Clone)]
pub struct GuardExpectation {
    /// Rewritten spans, disjoint, ascending.
    pub segments: Vec<GuardSegment>,
    /// Total rewrite count across the row's literals.
    pub count: usize,
    /// True when every touched literal already carries the rewritten
    /// form (replay: nothing to write, nothing to prove beyond equal).
    pub replayed: bool,
}

/// Recompute what an `update` guard row's literals must hold: every
/// string token STARTING on `row_line` rewritten by `table`
/// (rewritten literal bytes stay opaque when applied). Shared by
/// `apply` (writes these bytes), `lift` (same for methods), and
/// `verify` (proves them). `None` when no literal starts on the row
/// line: the row is stale.
pub fn guard_row_expectations(
    text: &str,
    lex: &Lexed,
    row_line: usize,
    table: &InsertTable,
) -> Option<GuardExpectation> {
    let mut segments = Vec::new();
    let mut count = 0;
    let mut replayed = true;
    let mut any = false;
    for (start, end) in lex.string_ranges() {
        if lex.line_of(start) != row_line {
            continue;
        }
        any = true;
        let token = &text[start..end];
        let (rewritten, rewrites) = rewrite_guard_token(token, table);
        count += rewrites;
        if rewrites == 0 && !token_names_rewritten(token, table) {
            replayed = false;
        }
        if rewrites == 0 {
            continue;
        }
        // The rewrite inserts no newlines: rewritten lines align 1:1
        // with the token's spanned lines.
        let old_lines: Vec<&str> = token.split('\n').collect();
        let new_lines: Vec<&str> = rewritten.split('\n').collect();
        if old_lines.len() != new_lines.len() {
            // Unreachable (insertions hold no `\n`): fail closed by
            // refusing the row rather than misaligning it.
            return None;
        }
        for (index, new_seg) in new_lines.iter().enumerate() {
            let line_no = row_line + index;
            let (line_start, line_end) = lex.line_range(line_no)?;
            // Old segment bounds within the line: first/last token
            // lines are partial, middle lines run to the newline
            // (exclusive: the terminator itself is never rewritten).
            let seg_start = if index == 0 { start } else { line_start };
            let seg_end = if index + 1 == old_lines.len() {
                end
            } else {
                line_end.saturating_sub(1).max(seg_start)
            };
            segments.push(GuardSegment {
                line: line_no,
                start: seg_start,
                end: seg_end,
                bytes: new_seg.bytes().collect(),
            });
        }
    }
    if !any {
        return None;
    }
    Some(GuardExpectation {
        segments,
        count,
        replayed: replayed && count == 0,
    })
}

/// Splice guard segments into full-file bytes (for `apply`/`lift`
/// writes). Segments must be in-bounds, disjoint, and newline-free;
/// violations fail closed with `None`.
pub fn apply_guard_segments(text: &[u8], segments: &[GuardSegment]) -> Option<Vec<u8>> {
    let mut ordered: Vec<&GuardSegment> = segments.iter().collect();
    ordered.sort_by_key(|seg| std::cmp::Reverse(seg.start));
    let mut out = text.to_vec();
    let mut floor = text.len();
    for seg in ordered {
        if seg.bytes.contains(&b'\n')
            || seg.end > floor
            || seg.start > seg.end
            || seg.end > text.len()
        {
            return None;
        }
        floor = seg.start;
        out.splice(seg.start..seg.end, seg.bytes.iter().copied());
    }
    Some(out)
}

/// Expected bytes and classes for one line under guard segments (for
/// `verify` pairing). `line_start` is the line's absolute offset;
/// segments outside the line are ignored, overlaps fail with `None`.
pub fn guard_line_expected(
    line_bytes: &[u8],
    line_classes: &[Class],
    line_start: usize,
    segments: &[GuardSegment],
) -> Option<(Vec<u8>, Vec<Class>)> {
    if line_bytes.len() != line_classes.len() {
        return None;
    }
    let mut here: Vec<&GuardSegment> = segments
        .iter()
        .filter(|seg| seg.start >= line_start && seg.end <= line_start + line_bytes.len())
        .collect();
    here.sort_by_key(|seg| std::cmp::Reverse(seg.start));
    let mut bytes = line_bytes.to_vec();
    let mut classes = line_classes.to_vec();
    let mut floor = line_bytes.len();
    for seg in here {
        let rel_start = seg.start - line_start;
        let rel_end = seg.end - line_start;
        if seg.bytes.contains(&b'\n') || rel_end > floor || rel_start > rel_end {
            return None;
        }
        floor = rel_start;
        bytes.splice(rel_start..rel_end, seg.bytes.iter().copied());
        let opaque = vec![Class::Opaque; seg.bytes.len()];
        classes.splice(rel_start..rel_end, opaque);
    }
    Some((bytes, classes))
}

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
                && tokens.get(probe).is_none_or(|next| {
                    lex.line_of(next.start) != lex.line_of(dot2.start)
                });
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
        let continuation = tokens.get(at).is_some_and(|next| next.kind == TokenKind::Dot)
            && tokens.get(at + 1).is_some_and(|next| {
                next.kind == TokenKind::Ident && next.start == tokens[at].end
            });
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Pair two lines with file-true classes: each side lexed as a
    /// one-line file (all these cases are single-line complete).
    fn pair(base: &str, head: &str, table: &InsertTable) -> LineCheck {
        let base_lex = crate::lex::lex(base);
        let head_lex = crate::lex::lex(head);
        let base_classes: Vec<Class> =
            (0..base.len()).map(|at| base_lex.class_at(at)).collect();
        let head_classes: Vec<Class> =
            (0..head.len()).map(|at| head_lex.class_at(at)).collect();
        check_line_pair(
            base.as_bytes(),
            &base_classes,
            head.as_bytes(),
            &head_classes,
            table,
        )
    }

    #[test]
    fn line_pairs() {
        let table = InsertTable::new(&[("trace", &["trace_seeds", "trace_active"])]);
        assert_eq!(
            pair(
                "    self.trace_seeds.get(&id);\n",
                "    self.trace_seeds.get(&id);\n",
                &table
            ),
            LineCheck::Equal
        );
        assert_eq!(
            pair(
                "    self.trace_seeds.get(&id);\n",
                "    self.trace.trace_seeds.get(&id);\n",
                &table
            ),
            LineCheck::Insertions(1)
        );
        assert_eq!(
            pair(
                "    let a = self.trace_seeds; let b = other.trace_active;\n",
                "    let a = self.trace.trace_seeds; let b = other.trace.trace_active;\n",
                &table
            ),
            LineCheck::Insertions(2)
        );
        // Replay: already rewritten on both sides is equal.
        assert_eq!(
            pair(
                "    self.trace.trace_seeds;\n",
                "    self.trace.trace_seeds;\n",
                &table
            ),
            LineCheck::Equal
        );
        // Wrong component is a mismatch (`trace` owns the field).
        assert_eq!(
            pair(
                "    self.trace_seeds;\n",
                "    self.loader.trace_seeds;\n",
                &table
            ),
            LineCheck::Mismatch
        );
        // Strings are byte-compared.
        assert_eq!(
            pair(
                "    note(\"engine.trace_seeds\");\n",
                "    note(\"engine.trace.trace_seeds\");\n",
                &table
            ),
            LineCheck::Opaque
        );
        // Comments are byte-compared.
        assert_eq!(
            pair(
                "    self.trace_seeds; // trace_seeds\n",
                "    self.trace.trace_seeds; // trace.trace_seeds\n",
                &table
            ),
            LineCheck::Opaque
        );
        // A terminator change is a mismatch, never equal.
        assert_eq!(
            pair("    self.trace_seeds;\n", "    self.trace_seeds;\r\n", &table),
            LineCheck::Mismatch
        );
        assert_eq!(
            pair("    self.trace_seeds;\n", "    self.trace_seeds;", &table),
            LineCheck::Mismatch
        );
    }

    #[test]
    fn line_pair_zipper() {
        let table = InsertTable::new(&[("trace", &["ta", "tb"])]);
        // Honest insertions, counted positionally.
        for (base, head, count) in [
            ("    engine.ta\n", "    engine.trace.ta\n", 1),
            ("    x.ta\n", "    x.trace.ta\n", 1),
            (
                "    a.ta + b.tb\n",
                "    a.trace.ta + b.trace.tb\n",
                2,
            ),
            (
                "    a.trace.ta + b.tb\n",
                "    a.trace.ta + b.trace.tb\n",
                1,
            ),
            // B1: the moved name prefixes its component.
            (
                "    engine.prearm;\n",
                "    engine.prearm_watch.prearm;\n",
                1,
            ),
            (
                "    engine.prearm\n",
                "    engine.prearm_watch.prearm\n",
                1,
            ),
        ] {
            let table = if count == 1 && base.contains("prearm") {
                InsertTable::new(&[("prearm_watch", &["prearm"])])
            } else {
                table.clone()
            };
            assert_eq!(
                pair(base, head, &table),
                LineCheck::Insertions(count),
                "{base:?} -> {head:?}"
            );
        }
        // Anything else mismatches: removals (even offset by fresh
        // insertions on the same line), doubles, wrong components,
        // name swaps, boundary overruns, string rewrites, extra
        // tokens, reorderings.
        for (base, head) in [
            (
                "    other.trace.ta + engine.ta + engine.tb\n",
                "    other.ta + engine.trace.ta + engine.trace.tb\n",
            ),
            ("    engine.trace.ta\n", "    engine.ta\n"),
            ("    engine.ta\n", "    engine.trace.trace.ta\n"),
            ("    engine.ta\n", "    engine.loader.ta\n"),
            ("    engine.ta\n", "    engine.trace.tb\n"),
            ("    engine.tap\n", "    engine.trace.tap\n"),
            ("    a.ta\n", "    a.ta + 1\n"),
            ("    a.ta + b.tb\n", "    b.tb + a.ta\n"),
            // B1 negatives: prefix overruns and doubles.
            ("    engine.prearm\n", "    engine.prearm_watch.prearm_x\n"),
            (
                "    engine.prearm\n",
                "    engine.prearm_watch.prearm_watch.prearm\n",
            ),
            ("    engine.prearm\n", "    engine.loader.prearm\n"),
        ] {
            let table = if base.contains("prearm") {
                InsertTable::new(&[("prearm_watch", &["prearm"])])
            } else {
                table.clone()
            };
            assert_eq!(
                pair(base, head, &table),
                LineCheck::Mismatch,
                "{base:?} -> {head:?}"
            );
        }
        // End-anchored doubles: without the once-per-dot rule the
        // zipper would re-enter the dot and skip twice (killed here).
        let table = InsertTable::new(&[("ta", &["ta"])]);
        assert_eq!(
            pair("    engine.ta\n", "    engine.ta.ta.ta\n", &table),
            LineCheck::Mismatch
        );
        // Opaque divergences blame opaque, not mismatch.
        assert_eq!(
            pair(
                "    note(\"engine.ta\")\n",
                "    note(\"engine.trace.ta\")\n",
                &table
            ),
            LineCheck::Opaque
        );
    }

    #[test]
    fn multiline_opaque_interiors_refuse() {
        // Devin #1: insertions inside multi-line block comments or
        // strings are opaque on every interior line, never code.
        let table = InsertTable::new(&[("trace", &["ta"])]);
        let base = "/* open\nengine.ta\nclose */\nlet s = \"a\nengine.ta\nb\";\n";
        let head = "/* open\nengine.trace.ta\nclose */\nlet s = \"a\nengine.trace.ta\nb\";\n";
        let base_lex = crate::lex::lex(base);
        let head_lex = crate::lex::lex(head);
        for line in [2, 5] {
            let (b_start, b_end) = base_lex.line_range(line).expect("base range");
            let (h_start, h_end) = head_lex.line_range(line).expect("head range");
            let base_classes: Vec<Class> =
                (b_start..b_end).map(|at| base_lex.class_at(at)).collect();
            let head_classes: Vec<Class> =
                (h_start..h_end).map(|at| head_lex.class_at(at)).collect();
            assert_eq!(
                check_line_pair(
                    &base.as_bytes()[b_start..b_end],
                    &base_classes,
                    &head.as_bytes()[h_start..h_end],
                    &head_classes,
                    &table
                ),
                LineCheck::Opaque,
                "line {line}"
            );
        }
        // Byte-equal interiors stay equal (nothing changed).
        for line in [1, 3, 4, 6] {
            let (b_start, b_end) = base_lex.line_range(line).expect("base range");
            let base_classes: Vec<Class> =
                (b_start..b_end).map(|at| base_lex.class_at(at)).collect();
            assert_eq!(
                check_line_pair(
                    &base.as_bytes()[b_start..b_end],
                    &base_classes,
                    &base.as_bytes()[b_start..b_end],
                    &base_classes,
                    &table
                ),
                LineCheck::Equal,
                "line {line}"
            );
        }
    }

    #[test]
    fn guard_token_rewrite() {
        let table = InsertTable::new(&[("expected_exit", &["expected_target_exit"])]);
        let (token, count) = rewrite_guard_token(
            "\"    if x && engine.expected_target_exit() {\"",
            &table,
        );
        assert_eq!(count, 1);
        assert!(
            token.contains("engine.expected_exit.expected_target_exit()"),
            "{token}"
        );
        let (again, count) = rewrite_guard_token(&token, &table);
        assert_eq!((again, count), (token.clone(), 0));
        assert!(token_names_rewritten(&token, &table));
        // Word boundary: `.tap` is not `.ta`.
        let table = InsertTable::new(&[("trace", &["ta"])]);
        let (token, count) = rewrite_guard_token("\"x.tap and y.ta!\"", &table);
        assert_eq!(count, 1);
        assert!(token.contains("\"x.tap and y.trace.ta!\""), "{token}");
        // Raw strings and byte strings decode their interiors.
        let (token, count) = rewrite_guard_token("r#\"a.ta\"#", &table);
        assert_eq!((token.as_str(), count), ("r#\"a.trace.ta\"#", 1));
        let (token, count) = rewrite_guard_token("b\"a.ta\"", &table);
        assert_eq!((token.as_str(), count), ("b\"a.trace.ta\"", 1));
        // Multi-line tokens rewrite across lines, newlines preserved.
        let (token, count) = rewrite_guard_token("\"a.ta\nb.tb\"", &table);
        assert_eq!(count, 1);
        assert_eq!(token, "\"a.trace.ta\nb.tb\"");
    }

    #[test]
    fn string_hits_see_multiline() {
        let names: BTreeSet<&str> = ["ta", "tb"].into_iter().collect();
        let text = "let a = \"x.ta\";\n/* engine.ta */\nlet b = \"p\nq.tb\n\";\n";
        let lex = crate::lex::lex(text);
        let hits = string_hits(text, &lex, &names);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].start_line, 1);
        // The multi-line literal hits on its start line.
        assert_eq!(hits[1].start_line, 3);
        // The block comment never hits.
        assert!(!hits.iter().any(|hit| hit.start_line == 2));
    }

    #[test]
    fn guard_row_expectations_rewrite_lines() {
        let table = InsertTable::new(&[("trace", &["ta"])]);
        let text = "note(\"x.ta\");\nkeep();\n";
        let lex = crate::lex::lex(text);
        let exp = guard_row_expectations(text, &lex, 1, &table).expect("row");
        assert_eq!(exp.count, 1);
        assert!(!exp.replayed);
        assert_eq!(exp.segments.len(), 1);
        let applied = apply_guard_segments(text.as_bytes(), &exp.segments).expect("apply");
        assert_eq!(applied, b"note(\"x.trace.ta\");\nkeep();\n");
        // Per-line expectations keep classes aligned and opaque.
        let (line_start, line_end) = lex.line_range(1).expect("range");
        let classes: Vec<Class> = (line_start..line_end).map(|at| lex.class_at(at)).collect();
        let (bytes, out_classes) = guard_line_expected(
            &text.as_bytes()[line_start..line_end],
            &classes,
            line_start,
            &exp.segments,
        )
        .expect("line");
        assert_eq!(bytes, b"note(\"x.trace.ta\");\n");
        assert_eq!(bytes.len(), out_classes.len());
        let lit_at = bytes
            .windows(7)
            .position(|w| w == b".trace.")
            .expect("segment");
        assert_eq!(out_classes[lit_at], Class::Opaque);
        // No literal on the row line: stale.
        assert!(guard_row_expectations(text, &lex, 2, &table).is_none());
        // Replayed rows report replay with no segments.
        let text = "note(\"x.trace.ta\");\n";
        let lex = crate::lex::lex(text);
        let exp = guard_row_expectations(text, &lex, 1, &table).expect("row");
        assert_eq!(exp.count, 0);
        assert!(exp.replayed);
        assert!(exp.segments.is_empty());
        // Overlapping segments fail closed.
        let overlapping = vec![
            GuardSegment {
                line: 1,
                start: 0,
                end: 5,
                bytes: b"hello".to_vec(),
            },
            GuardSegment {
                line: 1,
                start: 3,
                end: 8,
                bytes: b"world".to_vec(),
            },
        ];
        assert!(apply_guard_segments(text.as_bytes(), &overlapping).is_none());
    }

    #[test]
    fn self_prefix() {
        let (text, count) = rewrite_self_prefix(
            "    self.trace.trace_seeds.get(&id);\n    let t = &self.trace;\n    note(\"self.trace.x\");",
            "trace",
        )
        .unwrap();
        assert_eq!(count, 2);
        assert!(text.contains("self.trace_seeds.get(&id);"), "{text}");
        assert!(text.contains("let t = &self;"), "{text}");
        assert!(text.contains("note(\"self.trace.x\");"), "{text}");
    }

    #[test]
    fn self_prefix_cross_line() {
        let (text, count) = rewrite_self_prefix(
            "    self\n        .trace.trace_seeds\n        .get(&id);",
            "trace",
        )
        .unwrap();
        assert_eq!(count, 1);
        assert!(text.contains(".trace_seeds"), "{text}");
        assert!(!text.contains(".trace.trace_seeds"), "{text}");
    }

    #[test]
    fn self_prefix_stranded_dot_errors() {
        // `self` + `.<comp>` with the rest past the line: shortening
        // would strand dot1, so this is unrepresentable.
        let error = rewrite_self_prefix("    self\n        .trace\n        .seeds;", "trace")
            .expect_err("must strand");
        assert_eq!(error.line, 1);
        // Trailing-dot form: `.<comp>.` at end of line strands the
        // same way when the rest continues below.
        let error = rewrite_self_prefix("    self\n        .trace.\n        seeds;", "trace")
            .expect_err("must strand");
        assert_eq!(error.line, 1);
        // Whole-value split across lines: same refusal.
        let error =
            rewrite_self_prefix("    foo(self\n        .trace);", "trace").expect_err("must strand");
        assert_eq!(error.line, 1);
    }

    #[test]
    fn unrewrite_round_trip() {
        let fields: BTreeSet<&str> = ["trace_seeds"].into_iter().collect();
        let methods: BTreeSet<&str> = ["service"].into_iter().collect();
        let lifted = "    self.trace_seeds.get(&id);\n    self.service();\n    let t = &self;";
        let base = unrewrite_self_prefix(lifted, "trace", &fields, &methods).unwrap();
        assert!(base.contains("self.trace.trace_seeds.get(&id);"), "{base}");
        assert!(base.contains("self.service();"), "{base}");
        assert!(base.contains("let t = &self.trace;"), "{base}");
        // And back.
        let (again, count) = rewrite_self_prefix(&base, "trace").unwrap();
        assert_eq!(count, 2);
        assert_eq!(again, lifted);
    }

    #[test]
    fn unrewrite_split_chain_restores_layout() {
        // Forward turns `self\n.comp.ta` into `self\n.ta`; inverse
        // must put the segment back after the continuation dot, not
        // after `self`.
        let fields: BTreeSet<&str> = ["ta"].into_iter().collect();
        let methods: BTreeSet<&str> = BTreeSet::new();
        let lifted = "    self\n        .ta;";
        let base = unrewrite_self_prefix(lifted, "trace", &fields, &methods).unwrap();
        assert_eq!(base, "    self\n        .trace.ta;");
        let (again, _) = rewrite_self_prefix(&base, "trace").unwrap();
        assert_eq!(again, lifted);
    }

    #[test]
    fn unrewrite_ambiguous() {
        let fields: BTreeSet<&str> = ["flag"].into_iter().collect();
        let methods: BTreeSet<&str> = ["flag"].into_iter().collect();
        // Call form keeps.
        let kept = unrewrite_self_prefix("    self.flag();", "trace", &fields, &methods).unwrap();
        assert_eq!(kept, "    self.flag();");
        // Bare form is ambiguous.
        assert_eq!(
            unrewrite_self_prefix("    let x = self.flag;", "trace", &fields, &methods),
            Err(1)
        );
    }
}
