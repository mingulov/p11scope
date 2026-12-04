//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! String-aware line edits shared by `apply`, `lift` and `verify`.
//!
//! Insertions (`.component` before a field or method) happen only in code.
//! String literals, character literals and comments are byte-preserved,
//! except at `update` guard rows, where moved path segments inside the
//! literal are rewritten. Anything containing a block comment is refused:
//! line pairing cannot see across lines.

use std::collections::{BTreeMap, BTreeSet};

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

/// Classify every byte of `line`. Returns the mask (true = code) and
/// whether the line touches a block comment (fail closed then).
pub fn classify_line(line: &str) -> (Vec<bool>, bool) {
    let bytes = line.as_bytes();
    let mut mask = vec![true; bytes.len()];
    let mut block = false;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                for bit in mask.iter_mut().skip(i) {
                    *bit = false;
                }
                break;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                block = true;
                break;
            }
            b'*' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                block = true;
                break;
            }
            b'"' => {
                i = skip_string(bytes, &mut mask, i, 0);
            }
            b'\'' => {
                i = skip_char_or_lifetime(bytes, &mut mask, i);
            }
            b'r' if is_raw_open(bytes, i) => {
                i = skip_raw_string(bytes, &mut mask, i);
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                i = skip_string(bytes, &mut mask, i + 1, 0);
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'\'' => {
                i = skip_char_or_lifetime(bytes, &mut mask, i + 1);
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'r' && is_raw_open(bytes, i + 1) => {
                i = skip_raw_string(bytes, &mut mask, i + 1);
            }
            _ => {
                i += 1;
            }
        }
    }
    (mask, block)
}

/// Byte ranges (start..end, end-exclusive) of the string literals on one
/// line: `"..."`, `r"..."`, `r#"..."#`, `b"..."`, `br"..."`. Character
/// literals and comments are excluded. Returns `None` when the line
/// touches a block comment or holds an unterminated string (the literal
/// may continue on another line: fail closed).
pub fn string_spans(line: &str) -> Option<Vec<(usize, usize)>> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b'/' if i + 1 < bytes.len() && matches!(bytes[i + 1], b'/' | b'*') => {
                if bytes[i + 1] == b'*' {
                    return None;
                }
                break;
            }
            b'*' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => return None,
            b'"' => {
                let start = i;
                i = skip_string_raw(bytes, i, 0)?;
                out.push((start, i));
            }
            b'\'' => {
                // A lifetime returns its own offset: step over the
                // quote then (else this loop never terminates).
                let end = skip_char_raw(bytes, i);
                i = if end > i { end } else { i + 1 };
            }
            b'r' if is_raw_open(bytes, i) => {
                let start = i;
                i = skip_raw_string_raw(bytes, i)?;
                out.push((start, i));
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'"' => {
                let start = i;
                i = skip_string_raw(bytes, i + 1, 0)?;
                out.push((start, i));
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'\'' => {
                let end = skip_char_raw(bytes, i + 1);
                i = if end > i + 1 { end } else { i + 2 };
            }
            b'b' if i + 1 < bytes.len() && bytes[i + 1] == b'r' && is_raw_open(bytes, i + 1) => {
                let start = i;
                i = skip_raw_string_raw(bytes, i + 1)?;
                out.push((start, i));
            }
            _ => {
                i += 1;
            }
        }
    }
    Some(out)
}

/// Skip a `"..."` string starting at the quote; mark text. An unterminated
/// string marks to end of line (the caller treats the line as suspect).
fn skip_string(bytes: &[u8], mask: &mut [bool], quote: usize, _hashes: usize) -> usize {
    let mut i = quote;
    mask[i] = false;
    i += 1;
    while i < bytes.len() {
        mask[i] = false;
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                mask[i] = false;
                i += 1;
            }
            continue;
        }
        i += 1;
        if bytes[i - 1] == b'"' {
            break;
        }
    }
    i
}

/// Skip a `"..."` string; `None` when unterminated on this line.
fn skip_string_raw(bytes: &[u8], quote: usize, _hashes: usize) -> Option<usize> {
    let mut i = quote + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        i += 1;
        if bytes[i - 1] == b'"' {
            return Some(i);
        }
    }
    None
}

/// True when `r` at `i` opens a raw string (`r"`, `r#"`, ...).
fn is_raw_open(bytes: &[u8], i: usize) -> bool {
    let mut j = i + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    j < bytes.len() && bytes[j] == b'"'
}

/// Skip a raw string starting at `r`; mark text.
fn skip_raw_string(bytes: &[u8], mask: &mut [bool], r: usize) -> usize {
    let mut j = r + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    let hashes = j - r - 1;
    mask[r..j.min(bytes.len())].fill(false);
    if j < bytes.len() {
        mask[j] = false;
        j += 1;
    }
    while j < bytes.len() {
        if bytes[j] == b'"' && bytes[j + 1..].starts_with(&vec![b'#'; hashes]) {
            mask[j] = false;
            for k in 1..=hashes {
                mask[j + k] = false;
            }
            return j + 1 + hashes;
        }
        mask[j] = false;
        j += 1;
    }
    j
}

/// Skip a raw string; `None` when unterminated on this line.
fn skip_raw_string_raw(bytes: &[u8], r: usize) -> Option<usize> {
    let mut j = r + 1;
    while j < bytes.len() && bytes[j] == b'#' {
        j += 1;
    }
    let hashes = j - r - 1;
    if j >= bytes.len() {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' && bytes[j + 1..].starts_with(&vec![b'#'; hashes]) {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    None
}

/// Skip a `'...'` char literal or a `'lifetime`: a quote followed by an
/// ident that is itself followed by another quote is a char literal
/// (marked text); otherwise a lifetime (left as code).
fn skip_char_or_lifetime(bytes: &[u8], mask: &mut [bool], quote: usize) -> usize {
    let end = skip_char_raw(bytes, quote);
    if end > quote {
        let len = mask.len();
        mask[quote..end.min(len)].fill(false);
        return end;
    }
    quote + 1
}

/// End offset past a char literal, or `quote` when this is a lifetime.
fn skip_char_raw(bytes: &[u8], quote: usize) -> usize {
    let mut i = quote + 1;
    if i < bytes.len() && bytes[i] == b'\\' {
        i += 1;
        if i < bytes.len() && bytes[i] == b'u' {
            while i < bytes.len() && bytes[i] != b'}' {
                i += 1;
            }
            i += 1;
        } else {
            i += 1;
        }
    } else {
        // One scalar value (possibly multibyte).
        let text = &bytes[i..];
        let Some(first) = text.iter().next() else {
            return quote;
        };
        let width = utf8_width(*first);
        i += width;
    }
    if i < bytes.len() && bytes[i] == b'\'' {
        return i + 1;
    }
    quote
}

/// UTF-8 sequence width from the lead byte.
fn utf8_width(lead: u8) -> usize {
    if lead < 0x80 {
        1
    } else if lead < 0xE0 {
        2
    } else if lead < 0xF0 {
        3
    } else {
        4
    }
}

/// True for identifier characters (conservative: Unicode alphanumeric or
/// underscore; p11scope idents are ASCII).
pub fn is_ident_char(byte: u8) -> bool {
    byte == b'_' || (byte as char).is_alphanumeric()
}

/// Outcome of pairing one base line with one head line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineCheck {
    /// Byte-equal.
    Equal,
    /// Head is base plus `n` (n >= 1) `.component` insertions in code.
    Insertions(usize),
    /// Not explainable by insertions.
    Mismatch,
    /// Either line touches a block comment or an unterminated string.
    Opaque,
}

/// Check that `head` equals `base` plus insertions of `.component`
/// before member names from `table`, in code only. Strings, chars and
/// line comments must be byte-equal. Comparison is a directional
/// positional zipper, never a net count: identical bytes pair
/// exactly; at a base `.name` (moved name, code, word boundary) the
/// head may carry exactly one `.component` insertion for a component
/// owning that name; anything else is a mismatch. Pre-existing
/// `.component.name` pairs byte-for-byte on both sides and can never
/// offset a removal, and there is no delete/replace move: a removed
/// insertion with compensating insertions elsewhere cannot verify.
pub fn check_line_pair(base: &str, head: &str, table: &InsertTable) -> LineCheck {
    if base == head {
        return LineCheck::Equal;
    }
    let (base_mask, base_block) = classify_line(base);
    let (head_mask, head_block) = classify_line(head);
    if base_block || head_block {
        return LineCheck::Opaque;
    }
    if string_spans(base).is_none() || string_spans(head).is_none() {
        return LineCheck::Opaque;
    }
    zip_insertions(
        base.as_bytes(),
        head.as_bytes(),
        &base_mask,
        &head_mask,
        table,
    )
}

/// Pair `base` with `head` byte by byte: `Insertions(n)` for `n`
/// fresh `.component` segments on the head side, `Mismatch` on any
/// other difference. Both masks must mark code at an insertion;
/// all other bytes must be identical.
fn zip_insertions(
    base: &[u8],
    head: &[u8],
    base_mask: &[bool],
    head_mask: &[bool],
    table: &InsertTable,
) -> LineCheck {
    let mut insertions = 0usize;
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
        // owns, at most once per dot (a doubled insertion is a
        // re-application bug, never an honest edit). Anything else
        // (including running out on one side) is a mismatch: no
        // delete, no replace.
        let Some((dot, resume)) = try_skip_insertion(
            base, head, base_mask, head_mask, table, &skipped_dots, i, j,
        ) else {
            return LineCheck::Mismatch;
        };
        skipped_dots.insert(dot);
        j = resume;
        insertions += 1;
    }
    if insertions == 0 {
        // Unreachable: identical lines return Equal above, and every
        // other path either mismatches or skips. Kept so a future
        // caller cannot mistake a vacuous pass for proof.
        LineCheck::Mismatch
    } else {
        LineCheck::Insertions(insertions)
    }
}

/// New head offset after skipping one `.component` insertion, or
/// `None`. Eager pairing may have consumed a shared `.name` prefix
/// (`.ta` vs `.trace` share `.t`), so anchor backward: find the dot
/// starting the base dotted name, read the full name, and require
/// the head to carry `.{comp}.` plus that same name from the
/// corresponding position, all code, with word boundaries. At most
/// one insertion per site: after skipping, pairing resumes inside
/// the shared name.
fn try_skip_insertion(
    base: &[u8],
    head: &[u8],
    base_mask: &[bool],
    head_mask: &[bool],
    table: &InsertTable,
    skipped_dots: &BTreeSet<usize>,
    i: usize,
    j: usize,
) -> Option<(usize, usize)> {
    // Back to the dot starting this dotted name: base[dot] must
    // be `.` with only ident bytes between it and i (at most the
    // current position; never across a non-ident byte).
    let mut dot = i;
    loop {
        match base.get(dot) {
            Some(&b'.') => break,
            Some(&byte) if is_ident_char(byte) => {
                if dot == 0 {
                    return None;
                }
                dot -= 1;
            }
            _ => return None,
        }
    }
    if !base_mask.get(dot).copied().unwrap_or(false) {
        return None;
    }
    // Full base name. The run is maximal, so the word boundary
    // holds by construction, and it cannot cross a string/comment
    // boundary (delimiters are non-ident), so with a code dot the
    // whole name is code.
    let mut end = dot + 1;
    while end < base.len() && is_ident_char(base[end]) {
        end += 1;
    }
    if end == dot + 1 {
        return None;
    }
    let name = &base[dot + 1..end];
    // One insertion per dot: a second `.component` at the same
    // site is a re-application bug, never an honest edit.
    if skipped_dots.contains(&dot) {
        return None;
    }
    // Corresponding head position: the consumed suffix must match
    // (it paired byte-for-byte to get here).
    let consumed = i - dot;
    let head_dot = j.checked_sub(consumed)?;
    if head.get(head_dot..j) != base.get(dot..i) {
        return None;
    }
    for (comp, names) in &table.map {
        if !names.iter().any(|owned| owned.as_bytes() == name) {
            continue;
        }
        let segment = format!(".{comp}.");
        let after = head_dot + segment.len();
        if !head.get(head_dot..).is_some_and(|tail| tail.starts_with(segment.as_bytes())) {
            continue;
        }
        if !head_mask
            .get(head_dot..after)
            .is_some_and(|span| span.iter().all(|masked| *masked))
        {
            continue;
        }
        if head.get(after..after + name.len()) != Some(name) {
            continue;
        }
        let head_end = after + name.len();
        if !head_mask
            .get(after..head_end)
            .is_some_and(|span| span.iter().all(|masked| *masked))
        {
            continue;
        }
        if head.get(head_end).is_some_and(|byte| is_ident_char(*byte)) {
            continue;
        }
        // Resume pairing inside the shared name, at base's offset.
        // Saturating: `i == dot` cannot reach here (an unconsumed
        // dot never matches an insertion prefix), and if it ever
        // did, pairing would fail closed at the next difference.
        return Some((dot, after + (i.saturating_sub(dot + 1))));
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

/// Rewrite `.name` to `.component.name` inside the string literals of
/// `line` for every `(component, names)` pair. Occurrences already of
/// the form `.component.name` are skipped. Returns the rewritten line
/// and the number of rewrites, or `None` when the line is opaque
/// (block comment or unterminated string).
pub fn rewrite_guards_in_strings(line: &str, table: &InsertTable) -> Option<(String, usize)> {
    let spans = string_spans(line)?;
    if spans.is_empty() {
        return Some((line.to_string(), 0));
    }
    let mut comps: Vec<(&str, &BTreeSet<&str>)> =
        table.map.iter().map(|(name, set)| (*name, set)).collect();
    comps.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    let bytes = line.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() + 32);
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        let in_string = spans.iter().any(|(start, end)| i >= *start && i < *end);
        if in_string && bytes[i] == b'.' {
            let mut rewritten = false;
            for (comp, names) in &comps {
                for name in names.iter() {
                    let dotted = format!(".{name}");
                    if bytes[i..].starts_with(dotted.as_bytes())
                        && !bytes
                            .get(i + dotted.len())
                            .is_some_and(|byte| is_ident_char(*byte))
                    {
                        // Skip `.comp.name` (already rewritten).
                        let back = format!(".{comp}");
                        let before = &bytes[..i];
                        if before.ends_with(back.as_bytes()) {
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
    Some((String::from_utf8(out).ok()?, count))
}

/// Find string literals (single-line) on `line` that contain `.name`
/// for any name in `names` (word boundary after). Returns the byte
/// ranges of the matching literals, or `None` when the line is opaque.
/// Linear in the line with no allocation: this runs over every line
/// of the tree.
pub fn guard_candidates(line: &str, names: &BTreeSet<&str>) -> Option<Vec<(usize, usize)>> {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'"') {
        return Some(Vec::new());
    }
    let spans = string_spans(line)?;
    let mut out = Vec::new();
    for (start, stop) in spans {
        let literal = &bytes[start..stop];
        let mut i = 0;
        while i < literal.len() {
            if literal[i] != b'.' {
                i += 1;
                continue;
            }
            let mut end = i + 1;
            while end < literal.len() && is_ident_char(literal[end]) {
                end += 1;
            }
            if end > i + 1
                && let Ok(word) = std::str::from_utf8(&literal[i + 1..end])
                && names.iter().any(|candidate| *candidate == word)
            {
                out.push((start, stop));
                break;
            }
            i = if end > i + 1 { end } else { i + 1 };
        }
    }
    Some(out)
}

/// Raw `.name` (dot, name, ASCII word boundary after) anywhere on
/// `line`, with no string/comment interpretation. Used only on opaque
/// lines, where [`guard_candidates`] cannot see: when this is false
/// the line provably holds no `.name` occurrence, so no string on it
/// can name a moved path and the line is safe to skip; when true the
/// caller must refuse, since the occurrence may sit inside a string
/// the line model cannot interpret. This mirrors the opaque-line
/// discipline of [`rewrite_self_prefix`] (raw `contains` check, the
/// caller fails closed). The boundary is ASCII-only on purpose: under
/// non-ASCII bytes it refuses where the scan might extend the word,
/// which is the conservative direction.
pub fn guard_suspect(line: &str, names: &BTreeSet<&str>) -> bool {
    let bytes = line.as_bytes();
    for name in names {
        let dotted = format!(".{name}");
        for (pos, _) in line.match_indices(dotted.as_str()) {
            let after = pos + dotted.len();
            let boundary = after >= bytes.len()
                || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
            if boundary {
                return true;
            }
        }
    }
    false
}

/// Rewrite `self.<comp>.` to `self.` and whole-value `self.<comp>` to
/// `self` in `text` (a method body), in code only. A `self` at end of
/// line whose next line opens with `.<comp>` shortens on the next line.
/// Returns the rewritten text, the rewrite count, and whether a
/// `self.<comp>` occurrence sits on an opaque line (block comment or
/// unterminated string: the caller must disqualify the method).
pub fn rewrite_self_prefix(text: &str, comp: &str) -> (String, usize, bool) {
    let mut count = 0;
    let mut multiline_hit = false;
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    for line in &lines {
        let (mask, block) = classify_line(line);
        let opaque = block || string_spans(line).is_none();
        let needle = format!("self.{comp}");
        if opaque {
            if line.contains(needle.as_str()) {
                multiline_hit = true;
            }
            out_lines.push((*line).to_string());
            continue;
        }
        let bytes = line.as_bytes();
        let mut rewritten: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if mask[i]
                && bytes[i..].starts_with(b"self.")
                && bytes[i + 5..].starts_with(comp.as_bytes())
            {
                let after_comp = i + 5 + comp.len();
                let next = bytes.get(after_comp).copied();
                let boundary_ok = next.is_none_or(|byte| !is_ident_char(byte));
                let before_ok = i == 0 || !is_ident_char(bytes[i - 1]);
                if boundary_ok && before_ok {
                    if next == Some(b'.') {
                        // `self.<comp>.rest` -> `self.rest`.
                        rewritten.extend_from_slice(b"self.");
                        i = after_comp + 1;
                        count += 1;
                        continue;
                    }
                    // Whole-value `self.<comp>` -> `self`.
                    rewritten.extend_from_slice(b"self");
                    i = after_comp;
                    count += 1;
                    continue;
                }
            }
            // Cross-line `self` at end of line with `.<comp>` opening
            // the next line: shorten on the next line (handled when the
            // next line is visited).
            rewritten.push(bytes[i]);
            i += 1;
        }
        out_lines.push(rewritten_string(&rewritten, line));
    }
    // Second pass: `self` at end of line with `.<comp>.rest` opening
    // the next line shortens on the next line. A whole `self.<comp>`
    // split across lines disqualifies (shortening would strand a bare
    // dot; rustfmt never emits this shape).
    let mut second: Vec<String> = out_lines;
    for number in 0..second.len().saturating_sub(1) {
        let (mask, block) = classify_line(&second[number].clone());
        if block || string_spans(&second[number]).is_none() {
            continue;
        }
        if trailing_self(&second[number], &mask).is_none() {
            continue;
        }
        let (next_mask, next_block) = classify_line(&second[number + 1].clone());
        if next_block || string_spans(&second[number + 1]).is_none() {
            continue;
        }
        if let Some(dot) = leading_member(&second[number + 1], &next_mask) {
            let next = second[number + 1].clone();
            if !next[dot + 1..].starts_with(comp) {
                continue;
            }
            let after = &next[dot + 1 + comp.len()..];
            if after.starts_with('.') {
                let mut fixed = next;
                fixed.replace_range(dot + 1..dot + 1 + comp.len() + 1, "");
                second[number + 1] = fixed;
                count += 1;
            } else if after.is_empty()
                || after
                    .chars()
                    .next()
                    .is_none_or(|char| !(char.is_alphanumeric() || char == '_'))
            {
                multiline_hit = true;
            }
        }
    }
    (second.join("\n"), count, multiline_hit)
}

/// Rebuild a rewritten line, falling back to the original on UTF-8 error.
fn rewritten_string(rewritten: &[u8], original: &str) -> String {
    String::from_utf8(rewritten.to_vec()).unwrap_or_else(|_| original.to_string())
}

/// Byte offset of a code `self` ending the line (word boundary before,
/// nothing but whitespace after), if any.
fn trailing_self(line: &str, mask: &[bool]) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end < 4 || &bytes[end - 4..end] != b"self" {
        return None;
    }
    let start = end - 4;
    if start > 0 && is_ident_char(bytes[start - 1]) {
        return None;
    }
    if !mask[start] {
        return None;
    }
    Some(start)
}

/// Byte offset of the dot opening a member continuation line
/// (whitespace, then `.`, then an ident char), if any.
pub(crate) fn leading_member(line: &str, mask: &[bool]) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i < bytes.len()
        && bytes[i] == b'.'
        && mask[i]
        && bytes
            .get(i + 1)
            .is_some_and(|byte| is_ident_char(*byte) || *byte == b'_')
    {
        Some(i)
    } else {
        None
    }
}

/// Undo [`rewrite_self_prefix`]: `self.<field>` becomes
/// `self.<comp>.<field>` for field-only names, whole-value `self`
/// becomes `self.<comp>`, and `self.<method>` stays for method-only
/// names. A name in both sets with no `(` lookahead is ambiguous.
/// Returns the rewritten text or the 1-based line of the ambiguity.
pub fn unrewrite_self_prefix(
    text: &str,
    comp: &str,
    fields: &BTreeSet<&str>,
    methods: &BTreeSet<&str>,
) -> Result<String, usize> {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len());
    for (number, line) in lines.iter().enumerate() {
        let (mask, block) = classify_line(line);
        if block || string_spans(line).is_none() {
            out_lines.push((*line).to_string());
            continue;
        }
        let bytes = line.as_bytes();
        let mut rewritten: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if mask[i] && bytes[i..].starts_with(b"self") {
                let before_ok = i == 0 || !is_ident_char(bytes[i - 1]);
                let after_self = i + 4;
                let boundary = bytes
                    .get(after_self)
                    .is_none_or(|byte| !is_ident_char(*byte));
                if before_ok && boundary {
                    if bytes.get(after_self) == Some(&b'.') {
                        // `self.<member>...`: read the member.
                        let mut end = after_self + 1;
                        while end < bytes.len() && is_ident_char(bytes[end]) {
                            end += 1;
                        }
                        let member = std::str::from_utf8(&bytes[after_self + 1..end]).unwrap_or("");
                        let in_fields = fields.contains(member);
                        let in_methods = methods.contains(member);
                        if in_fields && !in_methods {
                            rewritten.extend_from_slice(b"self.");
                            rewritten.extend_from_slice(comp.as_bytes());
                            rewritten.extend_from_slice(b".");
                            i = after_self + 1;
                            continue;
                        }
                        if in_fields && in_methods {
                            // Method call when `(` follows (same line).
                            let mut look = end;
                            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                                look += 1;
                            }
                            if bytes.get(look) == Some(&b'(') {
                                // Method call: keep.
                            } else {
                                return Err(number + 1);
                            }
                        }
                        // Method-only or unknown: keep.
                        rewritten.extend_from_slice(b"self.");
                        i = after_self + 1;
                        continue;
                    }
                    // Whole-value `self`, unless the next line
                    // continues with `.member` (peek the member kind).
                    let mut rest = after_self;
                    while rest < bytes.len() && bytes[rest].is_ascii_whitespace() {
                        rest += 1;
                    }
                    if rest == bytes.len()
                        && number + 1 < lines.len()
                        && let Some(member) = peek_continuation(lines[number + 1])
                    {
                        let in_fields = fields.contains(member.as_str());
                        let in_methods = methods.contains(member.as_str());
                        if in_methods && !in_fields {
                            // Method call split across lines: keep.
                            rewritten.extend_from_slice(b"self");
                            i = after_self;
                            continue;
                        }
                        if in_fields && in_methods {
                            // `(` lookahead on the next line.
                            let next = lines[number + 1];
                            let at =
                                next.find(member.as_str()).unwrap_or(next.len()) + member.len();
                            let mut look = at;
                            while look < next.len() && next.as_bytes()[look].is_ascii_whitespace() {
                                look += 1;
                            }
                            if next.as_bytes().get(look) == Some(&b'(') {
                                rewritten.extend_from_slice(b"self");
                                i = after_self;
                                continue;
                            }
                            return Err(number + 1);
                        }
                        // Field-only (or unknown, kept whole-value):
                        // `self.<comp>` reads `self.<comp>.<member>`
                        // across the break.
                    }
                    rewritten.extend_from_slice(b"self.");
                    rewritten.extend_from_slice(comp.as_bytes());
                    i = after_self;
                    continue;
                }
            }
            rewritten.push(bytes[i]);
            i += 1;
        }
        out_lines.push(rewritten_string(&rewritten, line));
    }
    Ok(out_lines.join("\n"))
}

/// The member name when `line` is a member continuation (whitespace,
/// `.`, ident), if the line is transparent.
fn peek_continuation(line: &str) -> Option<String> {
    let (mask, block) = classify_line(line);
    if block || string_spans(line).is_none() {
        return None;
    }
    let dot = leading_member(line, &mask)?;
    let bytes = line.as_bytes();
    let mut end = dot + 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    std::str::from_utf8(&bytes[dot + 1..end])
        .ok()
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_pairs() {
        let table = InsertTable::new(&[("trace", &["trace_seeds", "trace_active"])]);
        assert_eq!(
            check_line_pair(
                "    self.trace_seeds.get(&id);",
                "    self.trace_seeds.get(&id);",
                &table
            ),
            LineCheck::Equal
        );
        assert_eq!(
            check_line_pair(
                "    self.trace_seeds.get(&id);",
                "    self.trace.trace_seeds.get(&id);",
                &table
            ),
            LineCheck::Insertions(1)
        );
        assert_eq!(
            check_line_pair(
                "    let a = self.trace_seeds; let b = other.trace_active;",
                "    let a = self.trace.trace_seeds; let b = other.trace.trace_active;",
                &table
            ),
            LineCheck::Insertions(2)
        );
        // Replay: already rewritten on both sides is equal.
        assert_eq!(
            check_line_pair(
                "    self.trace.trace_seeds;",
                "    self.trace.trace_seeds;",
                &table
            ),
            LineCheck::Equal
        );
        // Wrong component is a mismatch (`trace` owns the field).
        assert_eq!(
            check_line_pair(
                "    self.trace_seeds;",
                "    self.loader.trace_seeds;",
                &table
            ),
            LineCheck::Mismatch
        );
        // Strings are byte-compared.
        assert_eq!(
            check_line_pair(
                r#"    note("engine.trace_seeds");"#,
                r#"    note("engine.trace.trace_seeds");"#,
                &table
            ),
            LineCheck::Mismatch
        );
        // Comments are byte-compared.
        assert_eq!(
            check_line_pair(
                "    self.trace_seeds; // trace_seeds",
                "    self.trace.trace_seeds; // trace.trace_seeds",
                &table
            ),
            LineCheck::Mismatch
        );
    }

    #[test]
    fn line_pair_zipper() {
        let table = InsertTable::new(&[("trace", &["ta", "tb"])]);
        // Honest insertions, counted positionally.
        for (base, head, count) in [
            ("    engine.ta", "    engine.trace.ta", 1),
            ("    x.ta", "    x.trace.ta", 1),
            (
                "    a.ta + b.tb",
                "    a.trace.ta + b.trace.tb",
                2,
            ),
            (
                "    a.trace.ta + b.tb",
                "    a.trace.ta + b.trace.tb",
                1,
            ),
        ] {
            assert_eq!(
                check_line_pair(base, head, &table),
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
                "    other.trace.ta + engine.ta + engine.tb",
                "    other.ta + engine.trace.ta + engine.trace.tb",
            ),
            ("    engine.trace.ta", "    engine.ta"),
            ("    engine.ta", "    engine.trace.trace.ta"),
            ("    engine.ta", "    engine.loader.ta"),
            ("    engine.ta", "    engine.trace.tb"),
            ("    engine.tap", "    engine.trace.tap"),
            (
                "    note(\"engine.ta\")",
                "    note(\"engine.trace.ta\")",
            ),
            ("    a.ta", "    a.ta + 1"),
            ("    a.ta + b.tb", "    b.tb + a.ta"),
        ] {
            assert_eq!(
                check_line_pair(base, head, &table),
                LineCheck::Mismatch,
                "{base:?} -> {head:?}"
            );
        }
    }

    #[test]
    fn guard_rewrite_skips_done() {
        let table = InsertTable::new(&[("expected_exit", &["expected_target_exit"])]);
        let (line, count) = rewrite_guards_in_strings(
            r#"        .split_once("    if x && engine.expected_target_exit() {")"#,
            &table,
        )
        .unwrap();
        assert_eq!(count, 1);
        assert!(
            line.contains("engine.expected_exit.expected_target_exit()"),
            "{line}"
        );
        let (again, count) = rewrite_guards_in_strings(&line, &table).unwrap();
        assert_eq!((again, count), (line, 0));
    }

    #[test]
    fn suspect_hits_raw_dotted_names() {
        let names: BTreeSet<&str> = ["ta", "tb"].into_iter().collect();
        // In a string, in a comment, at end of line, before closers.
        for line in [
            r#"    text.contains("engine.ta"); /* note */"#,
            r#"    /* engine.ta */ check("x")"#,
            r#"    x("y"); /* see .tb"#,
            "    tail = base.ta",
            "    f(.ta)",
            "    .tb",
        ] {
            assert!(guard_suspect(line, &names), "{line}");
        }
    }

    #[test]
    fn suspect_misses_prefixes_and_bare_names() {
        let names: BTreeSet<&str> = ["ta", "tb"].into_iter().collect();
        // `.tap` extends the word; bare `ta` lacks the dot.
        for line in [
            "    /* tap here for details */",
            "    x.tap(a); /* note */",
            "    x.ta_x; /* note */",
            "    let ta = retain(x);",
            "    note(\"tasty\")",
            "",
            "    // nothing to see",
        ] {
            assert!(!guard_suspect(line, &names), "{line}");
        }
        assert!(!guard_suspect("    x.ta", &BTreeSet::new()));
    }

    #[test]
    fn suspect_is_conservative_under_non_ascii() {
        let names: BTreeSet<&str> = ["ta"].into_iter().collect();
        // A non-ASCII byte after `.ta` refuses rather than risk a
        // missed scan hit on a non-ASCII name.
        assert!(guard_suspect("    x.ta\u{e9}", &names));
    }

    #[test]
    fn spans_opaque_on_block_comment() {
        // A block comment anywhere poisons the line, even when a
        // quoted `.ta` sits inside the comment (it must not read as
        // a string).
        assert_eq!(string_spans("    /* \".ta\" */ check(\"x\")"), None);
        assert_eq!(string_spans("    check(\"x\"); /* done */"), None);
        assert_eq!(string_spans("    tail */ check(\"x\")"), None);
    }

    #[test]
    fn spans_opaque_on_unterminated_string() {
        // A string that runs past end of line may continue
        // elsewhere: the line is opaque, not partially spanned.
        assert_eq!(string_spans("    note(\"engine.ta"), None);
        assert_eq!(string_spans("    note(r#\"engine.ta"), None);
        assert!(string_spans("    note(\"engine.ta\")").is_some());
        // A quote inside a line comment never opens a string.
        assert!(string_spans("    tail(); // \"open").is_some());
    }

    #[test]
    fn guard_rewrite_keeps_word_boundary() {
        // `.tap` is not `.ta` with something after: no rewrite.
        let table = InsertTable::new(&[("trace", &["ta"])]);
        let (line, count) =
            rewrite_guards_in_strings("    note(\"x.tap and y.ta!\")", &table).unwrap();
        assert_eq!(count, 1);
        assert!(line.contains("\"x.tap and y.trace.ta!\""), "{line}");
    }

    #[test]
    fn self_prefix() {
        let (text, count, multi) = rewrite_self_prefix(
            "    self.trace.trace_seeds.get(&id);\n    let t = &self.trace;\n    note(\"self.trace.x\");",
            "trace",
        );
        assert!(!multi);
        assert_eq!(count, 2);
        assert!(text.contains("self.trace_seeds.get(&id);"), "{text}");
        assert!(text.contains("let t = &self;"), "{text}");
        assert!(text.contains("note(\"self.trace.x\");"), "{text}");
    }

    #[test]
    fn self_prefix_cross_line() {
        let (text, count, multi) = rewrite_self_prefix(
            "    self\n        .trace.trace_seeds\n        .get(&id);",
            "trace",
        );
        assert!(!multi);
        assert_eq!(count, 1);
        assert!(text.contains(".trace_seeds"), "{text}");
        assert!(!text.contains(".trace.trace_seeds"), "{text}");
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
        let (again, count, multi) = rewrite_self_prefix(&base, "trace");
        assert!(!multi);
        assert_eq!(count, 2);
        assert_eq!(again, lifted);
    }

    #[test]
    fn lifetimes_terminate() {
        // Regression: the lexer once looped forever on lifetime quotes.
        let line = "fn f<'a>(x: &'a str, y: &'b u32) -> &'a str {";
        assert!(string_spans(line).unwrap().is_empty());
        let (mask, block) = classify_line(line);
        assert!(!block);
        assert!(mask.iter().all(|bit| *bit));
        let mixed = "let c = 'a'; let s = \"x.y\"; f::<'b>();";
        assert_eq!(string_spans(mixed).unwrap().len(), 1);
        let names: BTreeSet<&str> = ["y"].into_iter().collect();
        assert_eq!(guard_candidates(mixed, &names).unwrap().len(), 1);
        let lifetimes_only = "impl<'a> Foo<'a> { fn b(&'a self, x: b'a') {} }";
        assert!(string_spans(lifetimes_only).unwrap().is_empty());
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
