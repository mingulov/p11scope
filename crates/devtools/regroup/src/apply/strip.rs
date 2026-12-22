//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/devtools/regroup/src/apply.rs

use super::*;

/// One `.comp` needle set for [`strip_segments_text`]: the component
/// name, its `.comp.` segment bytes, and its member-name byte strings.
pub(super) type StripNeedles = (String, Vec<u8>, Vec<Vec<u8>>);

/// Strip `.component` segments from one file's text (pure half of
/// `strip_segments_table`, unit-tested below). Removal spans are byte
/// splices; every other byte is preserved exactly.
pub(super) fn strip_segments_text(
    text: &str,
    needles: &[StripNeedles],
    rel: &Path,
    updates: &BTreeSet<(PathBuf, usize)>,
) -> Result<String, Record> {
    use rustc_lexer::TokenKind;
    let lexed = crate::lex::lex(text);
    let bytes = text.as_bytes();
    let tokens = lexed.tokens();
    // Update-row literal token ranges (literals starting on update lines).
    let mut update_toks: Vec<(usize, usize, usize)> = Vec::new();
    for (start, end) in lexed.string_ranges() {
        let row = lexed.line_of(start);
        if updates.contains(&(rel.to_path_buf(), row)) {
            update_toks.push((start, end, row));
        }
    }
    // Removal spans (absolute), applied right to left.
    let mut removals: Vec<(usize, usize)> = Vec::new();
    // Per-update-row strip counts (for the `inverse_guard` check).
    let mut row_stripped: BTreeMap<usize, u32> = BTreeMap::new();
    // 1. Code-token sequences: Dot comp Dot name, all adjacent.
    let mut index = 0;
    while index < tokens.len() {
        if let Some(span) = strip_match_at(tokens, bytes, index, needles) {
            removals.push(span);
            index += 4;
        } else {
            index += 1;
        }
    }
    // 2. Update-row string interiors: byte scan bounded to interiors.
    for (start, end, row) in &update_toks {
        let token = &text[*start..*end];
        let Some((inner_start, inner_end)) = crate::edits::token_interior(token) else {
            continue;
        };
        let base = start + inner_start;
        let stop = start + inner_end;
        let mut i = base;
        while i < stop {
            if bytes[i] != b'.' {
                i += 1;
                continue;
            }
            let mut done = false;
            for (_, segment, names) in needles {
                if !bytes[i..stop].starts_with(segment) {
                    continue;
                }
                for name in names {
                    if bytes[i + segment.len()..stop].starts_with(name)
                        && bytes
                            .get(i + segment.len() + name.len())
                            .is_none_or(|byte| !crate::edits::is_ident_char(*byte))
                    {
                        // Drop `comp.`, keep the dot and the name.
                        removals.push((i + 1, i + segment.len()));
                        *row_stripped.entry(*row).or_insert(0) += 1;
                        i += segment.len();
                        done = true;
                        break;
                    }
                }
                if done {
                    break;
                }
            }
            if !done {
                i += 1;
            }
        }
    }
    // 3. Split chains: trailing code `.{comp}` with the member
    // opening the next line. Forward never emits this shape; it is
    // handled so hand-split inputs invert instead of corrupting.
    for line_no in 1..=lexed.line_count() {
        let Some((line_start, line_end)) = lexed.line_range(line_no) else {
            continue;
        };
        // Content end: before the terminator (`\r\n` or `\n`), which
        // the removal preserves.
        let mut content_end = line_end;
        if content_end > line_start && bytes[content_end - 1] == b'\n' {
            content_end -= 1;
            if content_end > line_start && bytes[content_end - 1] == b'\r' {
                content_end -= 1;
            }
        }
        // Last two significant tokens: Dot + comp, adjacent, with
        // whitespace only after, and non-whitespace before.
        let on_line = lexed.tokens_on_line(line_no);
        let significant: Vec<usize> = on_line
            .into_iter()
            .filter(|at| {
                !matches!(tokens[*at].kind, TokenKind::Whitespace)
                    && tokens[*at].start < content_end
            })
            .collect();
        if significant.len() < 3 {
            continue;
        }
        let (dot_at, comp_at) = (
            significant[significant.len() - 2],
            significant[significant.len() - 1],
        );
        let (dot, comp_tok) = (&tokens[dot_at], &tokens[comp_at]);
        if dot.kind != TokenKind::Dot
            || comp_tok.kind != TokenKind::Ident
            || comp_tok.start != dot.end
            || !bytes[comp_tok.end..content_end]
                .iter()
                .all(|byte| byte.is_ascii_whitespace())
        {
            continue;
        }
        let Ok(comp) = std::str::from_utf8(&bytes[comp_tok.start..comp_tok.end]) else {
            continue;
        };
        let Some(needle) = needles.iter().find(|(name, _, _)| name == comp) else {
            continue;
        };
        // Next line opens with Dot + member of this component.
        let Some((next_start, next_end)) = lexed.line_range(line_no + 1) else {
            continue;
        };
        let mut next_sig = lexed.tokens_on_line(line_no + 1).into_iter().filter(|at| {
            !matches!(tokens[*at].kind, TokenKind::Whitespace)
                && tokens[*at].start >= next_start
                && tokens[*at].start < next_end
        });
        let (Some(first), Some(second)) = (next_sig.next(), next_sig.next()) else {
            continue;
        };
        let (next_dot, member) = (&tokens[first], &tokens[second]);
        if next_dot.kind != TokenKind::Dot
            || member.kind != TokenKind::Ident
            || member.start != next_dot.end
            || !needle
                .2
                .iter()
                .any(|name| &bytes[member.start..member.end] == name.as_slice())
            || bytes
                .get(member.end)
                .is_some_and(|byte| crate::edits::is_ident_char(*byte))
        {
            continue;
        }
        removals.push((dot.start, content_end));
    }
    // 4. Update rows whose forward form is present but not strippable
    // refuse loudly (a boundary-aware search: `.comp.nameX` is
    // innocent, not a forward update).
    for (start, end, row) in &update_toks {
        if row_stripped.get(row).copied().unwrap_or(0) > 0 {
            continue;
        }
        let token = &text[*start..*end];
        let Some((inner_start, inner_end)) = crate::edits::token_interior(token) else {
            continue;
        };
        let interior = &token.as_bytes()[inner_start..inner_end];
        let still_forward = needles.iter().any(|(_, segment, names)| {
            names.iter().any(|name| {
                let want = segment.len() + name.len();
                interior.len() >= want
                    && (0..=interior.len() - want).any(|at| {
                        interior[at] == b'.'
                            && interior[at..].starts_with(segment)
                            && interior[at + segment.len()..].starts_with(name)
                            && interior
                                .get(at + want)
                                .is_none_or(|byte| !crate::edits::is_ident_char(*byte))
                    })
            })
        });
        if still_forward {
            return Err(Record::site(
                "inverse_guard",
                rel,
                *row,
                1,
                "guard update present but not reversible here".to_string(),
            ));
        }
    }
    // Apply right to left; overlaps fail closed (never produced above).
    removals.sort_by_key(|(start, _)| std::cmp::Reverse(*start));
    let mut out = bytes.to_vec();
    let mut floor = out.len();
    for (start, end) in &removals {
        if start > end || *end > floor || *end > out.len() {
            return Err(Record::site(
                "inverse_shape",
                rel,
                1,
                1,
                "strip spans misaligned; refusing".to_string(),
            ));
        }
        floor = *start;
        out.splice(start..end, []);
    }
    String::from_utf8(out).map_err(|_| {
        Record::site(
            "inverse_shape",
            rel,
            1,
            1,
            "stripping broke UTF-8".to_string(),
        )
    })
}

/// Match a code `.comp.name` strip at token `index` (Dot): the
/// removal span (`comp.` bytes) on success. All four tokens must be
/// adjacent code; the name must belong to the component with a word
/// boundary after.
pub(super) fn strip_match_at(
    tokens: &[crate::lex::LexToken],
    bytes: &[u8],
    index: usize,
    needles: &[StripNeedles],
) -> Option<(usize, usize)> {
    use rustc_lexer::TokenKind;
    let dot1 = tokens.get(index)?;
    if dot1.kind != TokenKind::Dot {
        return None;
    }
    let comp_tok = tokens.get(index + 1)?;
    if comp_tok.kind != TokenKind::Ident || comp_tok.start != dot1.end {
        return None;
    }
    let comp = std::str::from_utf8(&bytes[comp_tok.start..comp_tok.end]).ok()?;
    let needle = needles.iter().find(|(name, _, _)| name == comp)?;
    let dot2 = tokens.get(index + 2)?;
    if dot2.kind != TokenKind::Dot || dot2.start != comp_tok.end {
        return None;
    }
    let name_tok = tokens.get(index + 3)?;
    if name_tok.kind != TokenKind::Ident || name_tok.start != dot2.end {
        return None;
    }
    if !needle
        .2
        .iter()
        .any(|name| &bytes[name_tok.start..name_tok.end] == name.as_slice())
    {
        return None;
    }
    if bytes
        .get(name_tok.end)
        .is_some_and(|byte| crate::edits::is_ident_char(*byte))
    {
        return None;
    }
    Some((comp_tok.start, dot2.end))
}

/// Mask a current-tree declaration's visibility with `\0` for
/// comparison. Current declarations carry exactly one `pub(super)`
/// before the field name as code tokens (comments or strings
/// mentioning it do not count); the first match wins.
pub(super) fn mask_vis(decl: &[String], name: &str) -> Option<Vec<String>> {
    use rustc_lexer::TokenKind;
    let text = decl.concat();
    let lex = crate::lex::lex(&text);
    let bytes = text.as_bytes();
    let tokens = lex.tokens();
    // First `pub ( super )` code-token run immediately (past
    // whitespace) followed by the field-name ident with a boundary.
    // Comment/string mentions never match (opaque, not code).
    let mut hit = None;
    for (index, run) in tokens.windows(4).enumerate() {
        let is_pub = run[0].kind == TokenKind::Ident
            && matches!(&bytes[run[0].start..run[0].end], b"pub")
            && run[1].kind == TokenKind::OpenParen
            && run[2].kind == TokenKind::Ident
            && matches!(&bytes[run[2].start..run[2].end], b"super")
            && run[3].kind == TokenKind::CloseParen;
        if !is_pub {
            continue;
        }
        // Next code token past whitespace must be the name.
        let mut probe = index + 4;
        while tokens
            .get(probe)
            .is_some_and(|token| matches!(token.kind, TokenKind::Whitespace))
        {
            probe += 1;
        }
        if let Some(next) = tokens.get(probe)
            && next.kind == TokenKind::Ident
            && &bytes[next.start..next.end] == name.as_bytes()
            && bytes
                .get(next.end)
                .is_none_or(|byte| !crate::edits::is_ident_char(*byte))
        {
            hit = Some((run[0].start, run[3].end));
            break;
        }
    }
    let (start, end) = hit?;
    // Map the absolute span back onto decl lines (same concatenation).
    let mut owned = decl.to_vec();
    let mut offset = 0;
    for line in owned.iter_mut() {
        let line_end = offset + line.len();
        if start >= offset && end <= line_end {
            line.replace_range(start - offset..end - offset, "\0");
            return Some(owned);
        }
        offset = line_end;
    }
    None
}

/// Parse a `use self::<stem>::X;` or `use self::<stem>::{A, B};`
/// line (comment-free code bytes, single line) into its struct set,
/// via `syn`. `None` for any other shape (renames, globs, nesting,
/// restricted visibility, multi-line items).
pub(crate) fn parse_self_use(code: &str, stem: &str) -> Option<BTreeSet<String>> {
    let item: syn::ItemUse = syn::parse_str(code.trim()).ok()?;
    if !matches!(item.vis, syn::Visibility::Inherited) {
        return None;
    }
    let syn::UseTree::Path(first) = &item.tree else {
        return None;
    };
    if first.ident != "self" {
        return None;
    }
    let syn::UseTree::Path(second) = first.tree.as_ref() else {
        return None;
    };
    if second.ident != stem {
        return None;
    }
    let mut set = BTreeSet::new();
    match second.tree.as_ref() {
        syn::UseTree::Name(name) => {
            set.insert(name.ident.to_string());
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                let syn::UseTree::Name(name) = item else {
                    return None;
                };
                set.insert(name.ident.to_string());
            }
        }
        _ => return None,
    }
    if set.is_empty() { None } else { Some(set) }
}

/// Parse one physical line's comment-free code bytes as a plain
/// `use`/`pub use` item. Multi-line items never match (callers split
/// lines first); restricted visibility never matches.
pub(crate) fn parse_use_line(code: &str) -> Option<syn::ItemUse> {
    let item: syn::ItemUse = syn::parse_str(code.trim()).ok()?;
    match &item.vis {
        syn::Visibility::Inherited | syn::Visibility::Public(_) => Some(item),
        _ => None,
    }
}

/// Top-level names a `use` item binds. `None` when the set is
/// unknowable (a glob anywhere): callers fail closed.
pub(crate) fn use_provides(item: &syn::ItemUse) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    provides_tree(&item.tree, &mut out)?;
    Some(out)
}

/// Walk one use tree into `out`; `None` on globs.
pub(super) fn provides_tree(tree: &syn::UseTree, out: &mut BTreeSet<String>) -> Option<()> {
    match tree {
        syn::UseTree::Path(path) => provides_tree(&path.tree, out),
        syn::UseTree::Name(name) => {
            out.insert(name.ident.to_string());
            Some(())
        }
        syn::UseTree::Rename(rename) => {
            out.insert(rename.rename.to_string());
            Some(())
        }
        syn::UseTree::Glob(_) => None,
        syn::UseTree::Group(group) => {
            for item in &group.items {
                provides_tree(item, out)?;
            }
            Some(())
        }
    }
}

/// Reverse [`adapt_use_for_child`]: strip one added `super::` when the
/// line is `super::`-rooted. The caller also tries the line verbatim,
/// because plain copies are unchanged.
pub(super) fn unadapt_use_for_child(line: &str) -> Option<String> {
    let item: syn::ItemUse = syn::parse_str(line.trim()).ok()?;
    match &item.vis {
        syn::Visibility::Inherited | syn::Visibility::Public(_) => {}
        _ => return None,
    }
    let (root, start, end) = use_root(&item.tree)?;
    if root != "super" {
        return None;
    }
    let trimmed = line.trim();
    if !trimmed.is_char_boundary(start) || !trimmed.is_char_boundary(end) {
        return None;
    }
    // Drop `super::` (root ident plus the following path separator).
    let after = &trimmed[end..];
    let rest = after.strip_prefix("::")?;
    Some(format!("{}{rest}", &trimmed[..start]))
}

/// The root segment ident of a use tree plus its byte span in the
/// parsed snippet (single-line items only: multi-line spans refuse).
pub(super) fn use_root(tree: &syn::UseTree) -> Option<(String, usize, usize)> {
    let syn::UseTree::Path(path) = tree else {
        // A bare name/rename/glob has no path root to rewrite.
        return None;
    };
    let span = path.ident.span();
    let (start, end) = (span.start(), span.end());
    if start.line != 1 || end.line != 1 {
        return None;
    }
    Some((path.ident.to_string(), start.column, end.column))
}

/// Mask a reference declaration's visibility with `\0` for comparison.
pub(super) fn mask_ref_vis(field: &crate::shape::FieldShape) -> Option<Vec<String>> {
    let mut owned = field.text.clone();
    match field.vis {
        crate::shape::FieldVis::Inherited {
            ident_line,
            ident_col,
        } => {
            let index = ident_line.checked_sub(field.first_line)?;
            let line = owned.get(index)?.clone();
            if !line.is_char_boundary(ident_col) || ident_col > line.len() {
                return None;
            }
            // Marker plus the space the current side's `pub(super) `
            // leaves behind, so both sides compare equal.
            let mut replaced = line;
            replaced.insert_str(ident_col, "\0 ");
            owned[index] = replaced;
            Some(owned)
        }
        crate::shape::FieldVis::Explicit {
            start_line,
            start_col,
            end_line,
            end_col,
        } => {
            if start_line != end_line {
                return None;
            }
            let index = start_line.checked_sub(field.first_line)?;
            let line = owned.get(index)?.clone();
            if !line.is_char_boundary(start_col)
                || !line.is_char_boundary(end_col)
                || start_col >= end_col
                || end_col > line.len()
            {
                return None;
            }
            let mut replaced = line;
            replaced.replace_range(start_col..end_col, "\0");
            owned[index] = replaced;
            Some(owned)
        }
    }
}

/// Adapt a struct-file `use` line for a direct child module (the owner):
/// `super::`-rooted paths gain one `super::`, `self::`-rooted paths
/// become `super::`-rooted, everything else copies verbatim. The line
/// (comment-free code bytes) must parse as one plain `use`/`pub use`
/// item; the root rewrite splices at the root ident's span.
/// `None` for shapes outside the model.
pub fn adapt_use_for_child(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let item: syn::ItemUse = syn::parse_str(trimmed).ok()?;
    match &item.vis {
        syn::Visibility::Inherited | syn::Visibility::Public(_) => {}
        _ => return None,
    }
    let Some((root, start, end)) = use_root(&item.tree) else {
        return Some(trimmed.to_string());
    };
    if !trimmed.is_char_boundary(start)
        || !trimmed.is_char_boundary(end)
        || trimmed.get(start..end) != Some(root.as_str())
    {
        return None;
    }
    if root == "super" {
        Some(format!("{}super::{}", &trimmed[..start], &trimmed[start..]))
    } else if root == "self" {
        Some(format!("{}super{}", &trimmed[..start], &trimmed[end..]))
    } else {
        Some(trimmed.to_string())
    }
}

/// One non-rewrite error as a typed record naming the file and span.
/// The span path goes through the same containment as rewrite sites:
/// unresolvable paths stay in the detail text, never in `file`.
pub(super) fn push_other(
    others: &mut Vec<Record>,
    config: &Config,
    diagnostic: &crate::cargo::Diagnostic,
    tree: &Path,
) {
    let code = diagnostic.code.as_deref().unwrap_or("?");
    let message = diagnostic.message.lines().next().unwrap_or("").to_string();
    match diagnostic.spans.first() {
        Some(span) => match resolve_span_file(tree, &span.file) {
            Some(rel) => others.push(Record::site(
                "other_error",
                &rel,
                span.line_start,
                span.column_start,
                format!("config `{}`: [{code}] {message}", config.name),
            )),
            None => others.push(Record::plain(
                "other_error",
                format!(
                    "config `{}`: [{code}] {message} (at unresolvable {})",
                    config.name, span.file
                ),
            )),
        },
        None => others.push(Record::plain(
            "other_error",
            format!("config `{}`: [{code}] {message}", config.name),
        )),
    }
}
