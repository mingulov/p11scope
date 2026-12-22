//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/edits.rs

use super::*;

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
