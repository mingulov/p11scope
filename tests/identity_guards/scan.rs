//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Shared scan machinery for the identity guard targets: comment/string
//! blanking, test-span detection, enclosing-`fn` attribution, and the
//! production-hit scanner. Moved byte-identical out of
//! `tests/identity_guards.rs` (which owns the ratchet row) so the
//! makedev-verdict block can live in its own target.
use std::path::{Path, PathBuf};

#[path = "../../src/test_support/split_sources.rs"]
pub mod split_sources;
#[path = "../../src/test_support/test_paths.rs"]
mod test_paths;

/// Package root under test, independent of the runner's working directory.
pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// `text` with every comment, string and char literal blanked to spaces.
/// Newlines are kept, so line numbers and byte offsets still line up with
/// the original. Block comments are non-nested; lifetimes (`'a`) are not
/// chars. Blanked regions are replaced byte-for-byte with spaces, so no
/// partial UTF-8 sequence survives; code bytes pass through untouched.
pub fn strip_code(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
            }
            for j in [i, i + 1] {
                if j < bytes.len() {
                    out[j] = b' ';
                }
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if let Some(end) = raw_string_end(bytes, i) {
            for j in i..end {
                if bytes[j] != b'\n' {
                    out[j] = b' ';
                }
            }
            i = end;
            continue;
        }
        if bytes[i] == b'"' || (bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'"')) {
            let quote = if bytes[i] == b'b' { i + 1 } else { i };
            out[i] = b' ';
            if quote != i {
                out[quote] = b' ';
            }
            i = quote + 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out[i] = b' ';
                    if i + 1 < bytes.len() && bytes[i + 1] != b'\n' {
                        out[i + 1] = b' ';
                    }
                    i += 2;
                    continue;
                }
                let is_quote = bytes[i] == b'"';
                if bytes[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
                if is_quote {
                    break;
                }
            }
            continue;
        }
        if let Some(end) = char_end(bytes, i) {
            for slot in &mut out[i..end] {
                *slot = b' ';
            }
            i = end;
            continue;
        }
        i += 1;
    }
    String::from_utf8(out).expect("blanked regions keep valid UTF-8")
}

/// End offset (exclusive) of the raw string starting at `i`, if any:
/// `r"..."`, `r#"..."#`, with an optional `b`/`br` prefix.
pub fn raw_string_end(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    if bytes.get(j) == Some(&b'b') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    // A bare `r` in code (identifier character) is not a raw string.
    if bytes.get(j) != Some(&b'"') && bytes.get(j) != Some(&b'#') {
        return None;
    }
    // Avoid matching identifiers ending in `r` (e.g. `super`, `bar`):
    // the `r` must start the token.
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    if bytes[i] == b'b' && i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let mut hashes = 0;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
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

/// End offset (exclusive) of the char literal starting at `i`, if any.
/// Lifetimes (`'a`, `'static`) are not chars and return `None`.
pub fn char_end(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i;
    if bytes.get(j) == Some(&b'b') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'\'') {
        return None;
    }
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    j += 1;
    if bytes.get(j) == Some(&b'\\') {
        // Escaped char: scan to the closing quote on the same line.
        j += 1;
        while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
            j += 1;
        }
        return (bytes.get(j) == Some(&b'\'')).then(|| j + 1);
    }
    // Plain char: exactly one Unicode scalar, then the closing quote on
    // the same line. A bare lifetime (`'a`) has no closing quote.
    let mut k = j;
    while k < bytes.len() && bytes[k] != b'\'' && bytes[k] != b'\n' {
        k += 1;
    }
    if bytes.get(k) != Some(&b'\'') {
        return None;
    }
    let span = std::str::from_utf8(&bytes[j..k]).ok()?;
    (span.chars().count() == 1).then(|| k + 1)
}

pub fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Offset of the `}` matching the `{` at `open` in stripped text.
pub fn match_brace(stripped: &str, open: usize) -> Option<usize> {
    let bytes = stripped.as_bytes();
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let mut depth = 0u32;
    for (i, b) in bytes.iter().enumerate().skip(open) {
        if *b == b'{' {
            depth += 1;
        } else if *b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// One scanned file: original and stripped lines side by side, sharing
/// line numbers and byte offsets.
pub struct ScanFile {
    pub rel: String,
    pub lines: Vec<String>,
    pub stripped_lines: Vec<String>,
    pub stripped: String,
    pub line_starts: Vec<usize>,
}

pub fn scan_text(rel: &str, text: &str) -> ScanFile {
    let stripped = strip_code(text);
    let mut line_starts = vec![0];
    for (i, b) in stripped.bytes().enumerate() {
        if b == b'\n' {
            line_starts.push(i + 1);
        }
    }
    let lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let stripped_lines: Vec<String> = stripped.split('\n').map(str::to_string).collect();
    assert_eq!(
        lines.len(),
        stripped_lines.len(),
        "stripping keeps line counts in {rel}"
    );
    ScanFile {
        rel: rel.to_string(),
        lines,
        stripped_lines,
        stripped,
        line_starts,
    }
}

pub fn scan_path(root: &Path, path: &Path) -> ScanFile {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("guard reads {}: {error}", path.display()));
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    scan_text(&rel, &text)
}

/// Byte ranges of test-only code: `#[cfg(test)]` items, `#[test]` function
/// bodies, and `mod tests` bodies. A range that cannot be resolved exactly
/// is left out (fail closed: suspicious code gets flagged, never hidden).
pub fn test_ranges(file: &ScanFile) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    for (i, line) in file.lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            if let Some(range) = gated_item_range(file, i) {
                ranges.push(range);
            }
        } else if trimmed.starts_with("#[test]") {
            if let Some(range) = test_fn_range(file, i) {
                ranges.push(range);
            }
        } else if is_mod_tests_line(&file.stripped_lines[i])
            && let Some(range) = brace_range_from(file, i)
        {
            ranges.push(range);
        }
    }
    ranges
}

/// First line after `from` that carries code beyond attributes: skips blank
/// lines, attribute lines, and lines the stripper emptied (comments).
pub fn next_significant(file: &ScanFile, from: usize) -> Option<usize> {
    ((from + 1)..file.lines.len()).find(|j| {
        let original = file.lines[*j].trim_start();
        !original.starts_with('#') && !file.stripped_lines[*j].trim().is_empty()
    })
}

/// Range of the item a `#[cfg(test)]` line gates: a brace-matched block
/// for block items, or the declaration line for `;` items. Unknown item
/// shapes get a minimal range (fail closed).
pub fn gated_item_range(file: &ScanFile, attr: usize) -> Option<(usize, usize)> {
    let item = next_significant(file, attr)?;
    let head = item_head_kind(&file.stripped_lines[item])?;
    let start = file.line_starts[attr];
    match head {
        ItemHead::Block => brace_range_from(file, item).map(|(_, end)| (start, end)),
        ItemHead::Decl => {
            // Through the terminating `;`, bounded to the item's own lines.
            let base = file.line_starts[item];
            let tail = &file.stripped[base..];
            let semi = tail.find(';')?;
            if tail[..semi].lines().count() > 25 {
                return None;
            }
            Some((start, base + semi + 1))
        }
    }
}

/// Whether the item head opens a block or ends at `;`. `None` for shapes
/// this guard does not classify (fields, variants, statements): those get
/// no range and stay visible.
pub fn item_head_kind(stripped: &str) -> Option<ItemHead> {
    let head = stripped.trim_start();
    // Strip visibility and qualifiers to the item keyword.
    let mut words = head.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let mut keyword = words.next()?;
    if keyword == "pub" {
        // Skip a `(...)` scope, then take the next word.
        let mut rest = head.split_once("pub")?.1.trim_start();
        if rest.starts_with('(') {
            rest = rest.split(')').nth(1)?.trim_start();
        }
        keyword = rest
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()?;
    }
    if matches!(keyword, "unsafe" | "async" | "extern") {
        let rest = head.split_once(keyword)?.1;
        keyword = rest
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .find(|word| !word.is_empty())?;
    }
    match keyword {
        "mod" | "fn" | "struct" | "enum" | "union" | "trait" | "impl" => {
            if head.contains('{') || !head.contains(';') {
                Some(ItemHead::Block)
            } else {
                // `mod foo;` / `fn foo();`: declaration only.
                Some(ItemHead::Decl)
            }
        }
        "const" | "static" | "type" | "use" => Some(ItemHead::Decl),
        _ => None,
    }
}

#[derive(PartialEq, Eq)]
pub enum ItemHead {
    Block,
    Decl,
}

/// Range of the `#[test]` function: the attribute through the matched body.
pub fn test_fn_range(file: &ScanFile, attr: usize) -> Option<(usize, usize)> {
    let item = next_significant(file, attr)?;
    fn_defined_on(&file.stripped_lines[item])?;
    brace_range_from(file, item).map(|(_, end)| (file.line_starts[attr], end))
}

pub fn is_mod_tests_line(stripped: &str) -> bool {
    let mut search = stripped;
    while let Some(pos) = search.find("mod") {
        let before = pos == 0 || !is_ident_byte(search.as_bytes()[pos - 1]);
        let after_mod = &search[pos + 3..];
        let spaced = after_mod.starts_with(|c: char| c.is_whitespace());
        if before && spaced {
            let rest = after_mod.trim_start();
            if let Some(after) = rest.strip_prefix("tests")
                && (after.is_empty() || !is_ident_byte(after.as_bytes()[0]))
            {
                return rest.contains('{');
            }
        }
        search = after_mod;
    }
    false
}

/// Brace-matched range starting at the first `{` on or after `line`.
/// Bounded to 25 lines past `line` for the opening brace; the body itself
/// is matched exactly.
pub fn brace_range_from(file: &ScanFile, line: usize) -> Option<(usize, usize)> {
    let base = file.line_starts[line];
    let tail = &file.stripped[base..];
    let open = tail.find('{')?;
    if tail[..open].lines().count() > 25 {
        return None;
    }
    let close = match_brace(&file.stripped, base + open)?;
    Some((base, close + 1))
}

/// `Some(name)` when the stripped line defines `fn name` (not a pointer).
/// Byte-oriented: never slices at a non-boundary, so multibyte content
/// elsewhere on the line cannot panic the scan.
pub fn fn_defined_on(stripped: &str) -> Option<String> {
    let bytes = stripped.as_bytes();
    let mut found = None;
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i..].starts_with(b"fn ")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && let Some(name) = fn_name_after(stripped, i + 3)
        {
            found = Some(name);
        }
        i += 1;
    }
    found
}

pub fn fn_name_after(line: &str, mut i: usize) -> Option<String> {
    let bytes = line.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && is_ident_byte(bytes[i]) {
        i += 1;
    }
    if start == i {
        return None;
    }
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    match bytes.get(i) {
        // Byte indices span ASCII only (identifier plus whitespace), so the
        // slice always lands on char boundaries.
        Some(b'(') | Some(b'<') => Some(line[start..i].trim_end().to_string()),
        _ => None,
    }
}

/// Nearest enclosing `fn` at or above `line_no` (0-based): a candidate
/// only counts when the line sits inside its brace-matched body, so a hit
/// past a nested function's close still attributes to the outer function.
pub fn enclosing_fn(file: &ScanFile, line_no: usize) -> Option<String> {
    let offset = file.line_starts[line_no];
    for l in (0..=line_no).rev() {
        let Some(name) = fn_defined_on(&file.stripped_lines[l]) else {
            continue;
        };
        if l == line_no {
            return Some(name);
        }
        if let Some((_, end)) = brace_range_from(file, l)
            && offset < end
        {
            return Some(name);
        }
    }
    None
}

/// Every `.rs` file under `src/` and `crates/`, minus the test-only
/// files of `architecture/test-paths.txt`. Sorted for stable output.
pub fn scanned_rust_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut out = Vec::new();
    for top in ["src", "crates"] {
        walk_rust(&root, &root.join(top), &mut out);
    }
    out.sort();
    out
}

pub fn walk_rust(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|e| panic!("guard scans {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("guard reads every directory entry");
        let path = entry.path();
        if path.is_dir() {
            walk_rust(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if test_paths::is_test_path(&rel) {
                continue;
            }
            out.push(path);
        }
    }
}

#[derive(Debug)]
pub struct Hit {
    pub rel: String,
    pub line_no: usize,
    /// Zero-based index of this needle occurrence on its line. A line
    /// with two calls yields two hits; a per-line key would merge them
    /// and accept a same-line duplicate.
    pub occurrence: usize,
    pub func: String,
    pub text: String,
}

/// Hits of `needle` in one scanned file: comment- and string-free (via
/// [`strip_code`]) and outside [`test_ranges`]. One hit per needle
/// occurrence, not per line.
pub fn hits_in_file(file: &ScanFile, needle: &str) -> Vec<Hit> {
    let ranges = test_ranges(file);
    let mut hits = Vec::new();
    for (idx, stripped) in file.stripped_lines.iter().enumerate() {
        let occurrences = stripped.match_indices(needle).count();
        if occurrences == 0 {
            continue;
        }
        let offset = file.line_starts[idx];
        if ranges.iter().any(|(s, e)| *s <= offset && offset < *e) {
            continue;
        }
        for occurrence in 0..occurrences {
            hits.push(Hit {
                rel: file.rel.clone(),
                line_no: idx + 1,
                occurrence,
                func: enclosing_fn(file, idx).unwrap_or_else(|| "<top-level>".to_string()),
                text: file.lines[idx].trim().to_string(),
            });
        }
    }
    hits
}

/// Every `needle` occurrence in production code. Sorted by file, line,
/// occurrence.
pub fn production_hits(needle: &str) -> Vec<Hit> {
    let root = repo_root();
    let mut hits = Vec::new();
    for path in scanned_rust_files() {
        hits.extend(hits_in_file(&scan_path(&root, &path), needle));
    }
    hits.sort_by(|a, b| (&a.rel, a.line_no, a.occurrence).cmp(&(&b.rel, b.line_no, b.occurrence)));
    hits
}

/// The single production definition body of one item in one file,
/// parser-located through the split-sources helper (found wherever a
/// split moved it; zero or several matches fail typed), comment
/// stripped like the line scan it replaces.
pub fn single_item_inner_in_file(rel: &str, item: &str) -> String {
    strip_code(split_sources::item_inner(rel, item))
}
