//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/lift.rs

use super::*;

/// Locate a method by name within inherent `impl Struct` blocks.
/// Returns (first line with attrs, last line, lines).
pub(super) fn find_engine_method(
    file: &syn::File,
    lines: &[&str],
    struct_name: &str,
    name: &str,
) -> Option<(usize, usize, Vec<String>)> {
    let mut found = None;
    for item in &file.items {
        if let syn::Item::Impl(block) = item
            && block.trait_.is_none()
            && let syn::Type::Path(ty) = block.self_ty.as_ref()
            && ty.qself.is_none()
            && ty.path.is_ident(struct_name)
        {
            for inner in &block.items {
                if let syn::ImplItem::Fn(method) = inner
                    && method.sig.ident == name
                {
                    let (start, end) = node_lines(method);
                    let first = item_first_line(lines, &method.attrs, start.min(end));
                    found = Some((
                        first,
                        end,
                        lines[first - 1..end.min(lines.len())]
                            .iter()
                            .map(ToString::to_string)
                            .collect(),
                    ));
                }
            }
        }
    }
    found
}

/// Lifted-method line ranges by (file, name).
pub(super) type LiftedRanges = BTreeMap<(PathBuf, String), (usize, usize)>;

/// Current line ranges of the lifted methods (impl Struct, by file+name).
pub(super) fn lifted_ranges(
    session: &Session,
    spec: &Spec,
    kept: &[&Candidate],
) -> Result<LiftedRanges, RegroupError> {
    let _ = spec;
    let mut out = BTreeMap::new();
    let mut by_file: BTreeMap<PathBuf, Vec<&Candidate>> = BTreeMap::new();
    for candidate in kept {
        by_file
            .entry(candidate.file.clone())
            .or_default()
            .push(candidate);
    }
    for (rel, candidates) in by_file {
        let text = session.text(&rel)?;
        let file = parse_rs(&session.tree.join(&rel))?;
        let lines: Vec<&str> = text.lines().collect();
        for candidate in candidates {
            for item in &file.items {
                if let syn::Item::Impl(block) = item
                    && block.trait_.is_none()
                    && let syn::Type::Path(ty) = block.self_ty.as_ref()
                    && ty.qself.is_none()
                    && ty.path.is_ident(&candidate.struct_name)
                {
                    for inner in &block.items {
                        if let syn::ImplItem::Fn(method) = inner
                            && method.sig.ident == candidate.name
                        {
                            let (start, end) = node_lines(method);
                            let first = item_first_line(&lines, &method.attrs, start.min(end));
                            out.insert(
                                (candidate.file.clone(), candidate.name.clone()),
                                (first, end),
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Merge a round scratch report into the main report.
pub(super) fn merge_round(report: &mut Report, round: Report) {
    for (key, count) in round.summary {
        report.count(&key, count);
    }
    for record in round.records {
        report.push(record);
    }
}

/// Remove a method's lines (1-based inclusive) plus one separator
/// blank: the preceding blank, unless the method is first in its block
/// (the line above the blank opens the block) or no blank precedes, in
/// which case the following blank. When the block would empty to a bare
/// opener, the preceding blank goes instead. Blankness and the opener
/// / closer shapes come from the lexer (an empty line inside a
/// multi-line string is not a separator). Shared with `verify`, which
/// simulates removals with this exact function.
pub(crate) fn lift_remove_method(lines: &mut Vec<String>, first: usize, last: usize) {
    let mut ids: Vec<usize> = (1..=lines.len()).collect();
    lift_remove_method_tracked(lines, &mut ids, first, last);
}

/// [`lift_remove_method`] with parallel line identities: `ids` drains
/// identically to `lines`, and the dropped identities return, so
/// `verify` can mask exactly the removed base lines.
pub(crate) fn lift_remove_method_tracked(
    lines: &mut Vec<String>,
    ids: &mut Vec<usize>,
    first: usize,
    last: usize,
) -> Vec<usize> {
    // Lexed in place (whole-file lines: classes are exact, never
    // reconstituted from fragments). Lines are terminator-inclusive.
    let text = lines.concat();
    let lex = crate::lex::lex(&text);
    let classes = lex.classes();
    let blank = |line_no: usize| lex.line_is_blank(line_no);
    // Trailing code byte of a line (whitespace and opaque bytes
    // skipped): the opener/closer tests below.
    let trailing_code = |line_no: usize| -> Option<u8> {
        let (start, end) = lex.line_range(line_no)?;
        let bytes = text.as_bytes();
        (start..end).rev().find_map(|at| {
            (classes[at] == crate::lex::Class::Code && !bytes[at].is_ascii_whitespace())
                .then(|| bytes[at])
        })
    };
    // Trimmed content of a line, for the closer shape.
    let trimmed_is = |line_no: usize, want: &str| {
        lines
            .get(line_no.wrapping_sub(1))
            .is_some_and(|line| line.trim() == want)
    };
    // ... and the closer line must be all code (an opaque-interior
    // `}` is not a block close).
    let all_code = |line_no: usize| {
        lex.line_range(line_no).is_some_and(|(start, end)| {
            classes[start..end]
                .iter()
                .all(|class| *class != crate::lex::Class::Opaque)
        })
    };
    let above_blank = first > 1 && blank(first - 1);
    let opener_above = above_blank && first > 2 && trailing_code(first - 2) == Some(b'{');
    let below_blank = blank(last + 1);
    let below_close = trimmed_is(last + 1, "}") && all_code(last + 1);
    let (mut drain_start, mut drain_end) = (first, last);
    if above_blank && (!opener_above || below_close) {
        drain_start -= 1;
    } else if below_blank {
        drain_end += 1;
    }
    lines.drain(drain_start - 1..drain_end);
    ids.drain(drain_start - 1..drain_end).collect()
}

/// Insert method groups before an impl block's closing brace (1-based
/// `close_line`), with exactly one blank above the first group and
/// between groups. Blankness comes from the lexer. Shared with
/// `verify`.
pub(crate) fn lift_insert_before_close(
    lines: &mut Vec<String>,
    close_line: usize,
    groups: &[Vec<String>],
) {
    let blank_before = |lines: &[String], at: usize| {
        if at == 0 {
            return true;
        }
        let lex = crate::lex::lex(&lines.concat());
        lex.line_is_blank(at)
    };
    let mut at = close_line - 1;
    if !blank_before(lines, at) {
        lines.insert(at, "\n".to_string());
        at += 1;
    }
    let mut first = true;
    for group in groups {
        if !first {
            lines.insert(at, "\n".to_string());
            at += 1;
        }
        first = false;
        for line in group {
            lines.insert(at, line.clone());
            at += 1;
        }
    }
}
