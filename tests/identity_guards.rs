//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Identity guard rails: held-descriptor hashing, device-domain separation,
//! no new `makedev` bridges, and file learning never arming outside system
//! scope. Tests only; this packet touches no product file.
//!
//! Each guard pins its production function and carries an executed negative
//! control proving it can fail:
//!
//! - `held_fd_pin_survives_ancestor_swap` pins the held-fd rule behind
//!   [`KernelSelfMappingProbe::kernel_maps_key`] and
//!   `scripts/mapped-provider-pin.py` (hash and privately map the same
//!   held fd, never reopen by pathname). Control: the swapped pathname
//!   pins a different digest, so a path-reopening implementation fails.
//! - `device_domains_*` pins [`Device::to_kdev`] over recorded live btrfs
//!   pairs (maps device vs fstat device). Controls: the major-0 layout
//!   coincidence and the ext4 same-pairs control.
//! - `no_new_production_makedev_bridge` pins the single reviewed bridge
//!   (`MappedFile::key_is_identity`) and fails on any new production
//!   `makedev(` site. Control: the matcher self-test flags a bridge
//!   sample and clears comment/test samples.
//! - `non_system_scopes_never_arm_file_learning` pins the scope gate in
//!   `Engine::start_file_learning` (first, before any arming step) and
//!   its single production call site. Control: the gate predicate fails
//!   a gate-less sample.

use p11scope_manifest::identity::{KernelSelfMappingProbe, SelfMappingProbe, UnboundedProbeBudget};
use p11scope_manifest::maps::Device;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::io::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../src/test_support/split_sources.rs"]
mod split_sources;
#[path = "../src/test_support/test_paths.rs"]
mod test_paths;

/// Package root under test, independent of the runner's working directory.
fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// `text` with every comment, string and char literal blanked to spaces.
/// Newlines are kept, so line numbers and byte offsets still line up with
/// the original. Block comments are non-nested; lifetimes (`'a`) are not
/// chars. Blanked regions are replaced byte-for-byte with spaces, so no
/// partial UTF-8 sequence survives; code bytes pass through untouched.
fn strip_code(text: &str) -> String {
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
fn raw_string_end(bytes: &[u8], i: usize) -> Option<usize> {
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
fn char_end(bytes: &[u8], i: usize) -> Option<usize> {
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Offset of the `}` matching the `{` at `open` in stripped text.
fn match_brace(stripped: &str, open: usize) -> Option<usize> {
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
struct ScanFile {
    rel: String,
    lines: Vec<String>,
    stripped_lines: Vec<String>,
    stripped: String,
    line_starts: Vec<usize>,
}

fn scan_text(rel: &str, text: &str) -> ScanFile {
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

fn scan_path(root: &Path, path: &Path) -> ScanFile {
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
fn test_ranges(file: &ScanFile) -> Vec<(usize, usize)> {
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
fn next_significant(file: &ScanFile, from: usize) -> Option<usize> {
    ((from + 1)..file.lines.len()).find(|j| {
        let original = file.lines[*j].trim_start();
        !original.starts_with('#') && !file.stripped_lines[*j].trim().is_empty()
    })
}

/// Range of the item a `#[cfg(test)]` line gates: a brace-matched block
/// for block items, or the declaration line for `;` items. Unknown item
/// shapes get a minimal range (fail closed).
fn gated_item_range(file: &ScanFile, attr: usize) -> Option<(usize, usize)> {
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
fn item_head_kind(stripped: &str) -> Option<ItemHead> {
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
enum ItemHead {
    Block,
    Decl,
}

/// Range of the `#[test]` function: the attribute through the matched body.
fn test_fn_range(file: &ScanFile, attr: usize) -> Option<(usize, usize)> {
    let item = next_significant(file, attr)?;
    fn_defined_on(&file.stripped_lines[item])?;
    brace_range_from(file, item).map(|(_, end)| (file.line_starts[attr], end))
}

fn is_mod_tests_line(stripped: &str) -> bool {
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
fn brace_range_from(file: &ScanFile, line: usize) -> Option<(usize, usize)> {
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
fn fn_defined_on(stripped: &str) -> Option<String> {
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

fn fn_name_after(line: &str, mut i: usize) -> Option<String> {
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
fn enclosing_fn(file: &ScanFile, line_no: usize) -> Option<String> {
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
fn scanned_rust_files() -> Vec<PathBuf> {
    let root = repo_root();
    let mut out = Vec::new();
    for top in ["src", "crates"] {
        walk_rust(&root, &root.join(top), &mut out);
    }
    out.sort();
    out
}

fn walk_rust(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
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
struct Hit {
    rel: String,
    line_no: usize,
    /// Zero-based index of this needle occurrence on its line. A line
    /// with two calls yields two hits; a per-line key would merge them
    /// and accept a same-line duplicate.
    occurrence: usize,
    func: String,
    text: String,
}

/// Hits of `needle` in one scanned file: comment- and string-free (via
/// [`strip_code`]) and outside [`test_ranges`]. One hit per needle
/// occurrence, not per line.
fn hits_in_file(file: &ScanFile, needle: &str) -> Vec<Hit> {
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
fn production_hits(needle: &str) -> Vec<Hit> {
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
fn single_item_inner_in_file(rel: &str, item: &str) -> String {
    strip_code(split_sources::item_inner(rel, item))
}

/// Verify the single production arming call over split-aware chunks:
/// exactly one non-definition hit whose chunk context carries its
/// Detailed-only switch. Returns the hit's file and function.
/// Chunk coordinates stay inside the chunk they index, so a call
/// that a split moved keeps its context.
fn verify_run_arming_call(chunks: &[split_sources::Chunk]) -> Result<(String, String), String> {
    let mut found = Vec::new();
    for chunk in chunks {
        let file = scan_text(&chunk.file, &chunk.text);
        for hit in hits_in_file(&file, "start_file_learning") {
            if hit.text.contains("fn start_file_learning") {
                continue;
            }
            let end = hit.line_no.min(file.lines.len());
            let start = hit.line_no.saturating_sub(9);
            let context = file.lines[start..end].join("\n");
            if !context.contains("file_learning_armed") {
                return Err(format!(
                    "the arming call left its `file_learning_armed(policy)` (Detailed-only) switch ({}:{})",
                    hit.rel, hit.line_no
                ));
            }
            found.push((hit.rel.clone(), hit.func.clone()));
        }
    }
    if found.len() != 1 {
        return Err(format!(
            "expected the single production arming call, found {}: {:?}",
            found.len(),
            found
                .iter()
                .map(|(rel, func)| format!("{rel} in `{func}`"))
                .collect::<Vec<_>>()
        ));
    }
    let (rel, func) = found.into_iter().next().expect("checked above");
    if func != "capture_with_host" {
        return Err(format!(
            "the arming call moved to `{func}`; re-pin file and function, keeping the Detailed-only switch"
        ));
    }
    Ok((rel, func))
}

fn write_fixture_file(dir: &tempfile::TempDir, rel: &str, text: &str) {
    let path = dir.path().join(rel);
    std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dirs");
    std::fs::write(&path, text).expect("fixture writes");
}

/// Killing fixture: the filesystem gate sits in a later item while
/// the bridge body is empty; the parser-located body must not see it.
#[test]
fn bridge_gate_check_rejects_gate_outside_bridge() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct MappedFile;\n\nimpl MappedFile {\n    fn key_is_identity(&self) {\n    }\n\n    fn innocent_later_item(&self) {\n        let _ = KEY_IS_IDENTITY_FILESYSTEMS;\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "MappedFile::key_is_identity");
    assert!(!body.contains("KEY_IS_IDENTITY_FILESYSTEMS"));
}

/// Killing fixture: the scope gate and arming step sit in a later
/// item while the learner body is empty.
#[test]
fn learner_gate_check_rejects_gate_outside_learner() {
    let dir = tempfile::tempdir().expect("fixture tempdir");
    write_fixture_file(
        &dir,
        "src/fx.rs",
        "struct Engine;\n\nimpl Engine {\n    fn start_file_learning(&mut self) {\n    }\n\n    fn innocent_later_item(&mut self) {\n        if !matches!(self.scope, Scope::System) {\n            return;\n        }\n        FileLearner::start();\n    }\n}\n",
    );
    let body = split_sources::item_inner_at(dir.path(), "src/fx.rs", "Engine::start_file_learning");
    assert!(!gate_returns_before_arm(&body));
}

/// The no-new-bridge guard: every production `makedev(` site must be a
/// reviewed entry below: the bridge, or a same-domain encoder with its
/// justification. `makedev` builds the userspace `st_dev` layout, so any
/// new production use either compares across device domains (the btrfs
/// trap in `crates/manifest/src/maps.rs`) or needs a reviewed
/// same-domain justification in the allowlist. Test fixtures may build
/// `st_dev` values freely; they are excluded by [`test_ranges`] and the
/// test-file rules, never by name.
///
/// Pins `MappedFile::key_is_identity` (`src/discovery/identity/file_proofs_keys.rs`): the
/// single reviewed bridge, which compares a `makedev`-rebuilt maps pair
/// with fstat identity only on `KEY_IS_IDENTITY_FILESYSTEMS`. Plus the
/// one reviewed same-domain encoder: `MapsDev::to_stat`
/// (`crates/shared/scopekit-identity/src/dev.rs`) builds the `st_dev`
/// word from a rendered pair with no comparison and no filesystem
/// claim; the comparison and the gate stay in `key_is_identity` until
/// the `file` module owns the bridge at the switch.
///
/// The pin is per entry (file, function, line, occurrence), compared
/// as an exact multiset: a moved, removed, or duplicated site reds, as
/// does any redistribution of hits between entries — including a second
/// call on an already-pinned line. A bare total count would accept the
/// bridge losing its call while the encoder gains a second one, so the
/// count assert is gone on purpose.
struct AllowedMakedevSite {
    file: &'static str,
    func: &'static str,
    line: usize,
    occurrence: usize,
    reason: &'static str,
}

const ALLOWED_MAKEDEV_SITES: &[AllowedMakedevSite] = &[
    AllowedMakedevSite {
        file: "src/discovery/identity/file_proofs_keys.rs",
        func: "key_is_identity",
        line: 174,
        occurrence: 0,
        reason: "the reviewed bridge: compares a makedev-rebuilt maps pair \
                 with fstat identity only on KEY_IS_IDENTITY_FILESYSTEMS",
    },
    AllowedMakedevSite {
        file: "crates/shared/scopekit-identity/src/dev.rs",
        func: "to_stat",
        line: 146,
        occurrence: 0,
        reason: "pure same-domain encoder: builds the st_dev word from a \
                 rendered pair; no comparison, no filesystem claim",
    },
];

/// Exact-multiset verdict over observed `(file, func, line,
/// occurrence)` hits: `Ok` iff the sorted hits equal the sorted
/// allowlist entries. Pure so the redistribution cases below execute
/// without mutating the tree.
fn check_makedev_allowlist(hits: &[(String, String, usize, usize)]) -> Result<(), String> {
    let mut observed: Vec<(&str, &str, usize, usize)> = hits
        .iter()
        .map(|(rel, func, line, occurrence)| (rel.as_str(), func.as_str(), *line, *occurrence))
        .collect();
    observed.sort();
    let expected: Vec<(&str, &str, usize, usize)> = {
        let mut entries: Vec<(&str, &str, usize, usize)> = ALLOWED_MAKEDEV_SITES
            .iter()
            .map(|site| (site.file, site.func, site.line, site.occurrence))
            .collect();
        entries.sort();
        entries
    };
    if observed == expected {
        return Ok(());
    }
    let mut missing: Vec<String> = Vec::new();
    for site in ALLOWED_MAKEDEV_SITES {
        if !observed.contains(&(site.file, site.func, site.line, site.occurrence)) {
            missing.push(format!(
                "{}:{} in `{}` ({})",
                site.file, site.line, site.func, site.reason
            ));
        }
    }
    let mut unexpected: Vec<String> = Vec::new();
    for (rel, func, line, occurrence) in &observed {
        if !expected.contains(&(*rel, *func, *line, *occurrence)) {
            unexpected.push(format!("{rel}:{line} occurrence {occurrence} in `{func}`"));
        }
    }
    Err(format!(
        "production `makedev(` sites do not match the reviewed allowlist; a maps/fstat \
         comparison here is a device-domain bridge (see the `Device::from_kdev` docs). \
         Same-domain uses need a reviewed allowlist entry with justification; a moved entry \
         needs re-pinning with review.\nmissing reviewed entries:\n{}\nunexpected hits:\n{}",
        missing.join("\n"),
        unexpected.join("\n"),
    ))
}

#[test]
fn no_new_production_makedev_bridge() {
    let hits = production_hits("makedev(");
    let observed: Vec<(String, String, usize, usize)> = hits
        .iter()
        .map(|hit| {
            (
                hit.rel.clone(),
                hit.func.clone(),
                hit.line_no,
                hit.occurrence,
            )
        })
        .collect();
    if let Err(report) = check_makedev_allowlist(&observed) {
        let texts: Vec<String> = hits
            .iter()
            .map(|hit| {
                format!(
                    "{}:{} in `{}`: {}",
                    hit.rel, hit.line_no, hit.func, hit.text
                )
            })
            .collect();
        panic!("{report}\nobserved hit texts:\n{}", texts.join("\n"));
    }
    let body = single_item_inner_in_file(
        "src/discovery/identity/file_proofs_keys.rs",
        "MappedFile::key_is_identity",
    );
    assert!(
        body.contains("KEY_IS_IDENTITY_FILESYSTEMS"),
        "the reviewed bridge lost its filesystem gate; without it the `makedev` comparison \
         runs on btrfs/overlay too",
    );
}

/// The allowlist verdict accepts exactly the reviewed entries.
/// Hits arrive deliberately unsorted relative to the sorted tuple
/// order (`src/...` before `crates/...`): the verdict sorts both
/// sides, so removing either sort reds here.
#[test]
fn makedev_allowlist_accepts_exact_entries() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            174,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
    ];
    assert!(check_makedev_allowlist(&hits).is_ok());
}

/// Bridge call removed: one hit cannot satisfy two entries.
#[test]
fn makedev_allowlist_rejects_bridge_removed() {
    let hits = [(
        "crates/shared/scopekit-identity/src/dev.rs".to_string(),
        "to_stat".to_string(),
        146,
        0,
    )];
    let report = check_makedev_allowlist(&hits).expect_err("bridge removal must red");
    assert!(report.contains("missing reviewed entries"), "{report}");
    assert!(report.contains("key_is_identity"), "{report}");
}

/// Duplicate encoder call on another line: the extra hit matches no
/// entry.
#[test]
fn makedev_allowlist_rejects_duplicate_encoder() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            174,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            147,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a duplicate call must red");
    assert!(report.contains("unexpected hits"), "{report}");
}

/// Duplicate encoder call on the SAME pinned line: the second
/// occurrence (ordinal 1) matches no entry. A per-line key would
/// merge the two calls and stay green.
#[test]
fn makedev_allowlist_rejects_same_line_duplicate() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            174,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            1,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a same-line duplicate must red");
    assert!(report.contains("unexpected hits"), "{report}");
    assert!(report.contains("occurrence 1"), "{report}");
}

/// The scanner emits one hit per needle occurrence: two calls on one
/// production line yield two hits with ordinals 0 and 1. Without
/// this, the verdict above could never observe a same-line duplicate.
#[test]
fn makedev_scanner_emits_one_hit_per_occurrence() {
    let text = "fn bridge() -> u64 {\n    libc::makedev(0, 1) + libc::makedev(0, 2)\n}\n";
    let hits = hits_in_file(&scan_text("sample.rs", text), "makedev(");
    assert_eq!(
        hits.len(),
        2,
        "two calls on one line must yield two hits, got {hits:?}"
    );
    assert_eq!((hits[0].line_no, hits[0].occurrence), (2, 0));
    assert_eq!((hits[1].line_no, hits[1].occurrence), (2, 1));
    assert_eq!(hits[0].func, "bridge");
}

/// Redistribution: the bridge loses its call while the encoder gains
/// a second one. Total count is unchanged, so only the exact-entry
/// comparison reds.
#[test]
fn makedev_allowlist_rejects_redistribution() {
    let hits = [
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            147,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("redistribution must red");
    assert!(report.contains("missing reviewed entries"), "{report}");
    assert!(report.contains("unexpected hits"), "{report}");
}

/// A moved entry reds: the line is part of the stable key, so moving
/// the reviewed call even by one line needs re-pinning with review.
#[test]
fn makedev_allowlist_rejects_moved_entry() {
    let hits = [
        (
            "src/discovery/identity/file_proofs_keys.rs".to_string(),
            "key_is_identity".to_string(),
            175,
            0,
        ),
        (
            "crates/shared/scopekit-identity/src/dev.rs".to_string(),
            "to_stat".to_string(),
            146,
            0,
        ),
    ];
    let report = check_makedev_allowlist(&hits).expect_err("a moved entry must red");
    assert!(report.contains("re-pinning with review"), "{report}");
}

/// The non-member privacy guard: file learning arms for system scope only,
/// so a non-member opening a provider during a `run` (cgroup scope) is
/// never staged. The unit twin `learned_unavailable_files_a_named_gap`
/// pins the Pid behaviour; this guard pins the structural gate, which
/// covers every non-System scope including run's, plus the single
/// production call site behind the Detailed-only switch.
///
/// Pins `Engine::start_file_learning` (`src/discovery/engine.rs`) and its
/// call in `capture_with_host` (`src/run.rs`).
#[test]
fn non_system_scopes_never_arm_file_learning() {
    let body = single_item_inner_in_file("src/discovery/engine.rs", "Engine::start_file_learning");
    assert!(
        gate_returns_before_arm(&body),
        "`Engine::start_file_learning` must return for non-System scopes before any arming \
         step (learner start, `*_rx = Some`, gap filing)",
    );
    let calls: Vec<Hit> = production_hits("start_file_learning")
        .into_iter()
        .filter(|hit| !hit.text.contains("fn start_file_learning"))
        .collect();
    assert_eq!(
        calls.len(),
        1,
        "expected the single production arming call; a new call site arms learning from a \
         new flow and must be reviewed: {:?}",
        calls
            .iter()
            .map(|hit| format!("{}:{} in `{}`", hit.rel, hit.line_no, hit.func))
            .collect::<Vec<_>>(),
    );
    let chunks = split_sources::production_chunks("src/run.rs");
    let (rel, func) = verify_run_arming_call(&chunks).expect("run arming call wiring holds");
    assert_eq!(
        (rel.as_str(), func.as_str()),
        (calls[0].rel.as_str(), calls[0].func.as_str()),
        "tree scan and chunk scan disagree on the arming call"
    );
    assert_eq!(
        func, "capture_with_host",
        "the arming call moved; re-pin file and function, keeping the Detailed-only switch"
    );
}

/// Killing test: the arming call moves to a split child at a
/// child-local line, while the root holds filler lines. Chunk
/// coordinates find the call and its switch; indexing the
/// concatenated text by the child-local line reads the filler
/// instead (the old defect, demonstrated below).
#[test]
fn arming_call_verdict_survives_a_split_child() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let root = dir.path().join("src/run.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let mut root_text = String::from("mod part;\n");
    for index in 0..30 {
        root_text.push_str(&format!("fn filler{index:02}() {{}}\n"));
    }
    std::fs::write(&root, &root_text).expect("root writes");
    let child = dir.path().join("src/run/part.rs");
    std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
    std::fs::write(
        &child,
        "//! split-from: src/run.rs\nfn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
    )
    .expect("child writes");
    let chunks = split_sources::production_chunks_at(dir.path(), "src/run.rs")
        .expect("fixture graph validates");
    let (rel, func) = verify_run_arming_call(&chunks).expect("verdict holds");
    assert_eq!(rel, "src/run/part.rs");
    assert_eq!(func, "capture_with_host");
    // The old defect: the child-local line 4 indexes filler in the
    // concatenated text, so the switch check reads the wrong lines.
    let concat = split_sources::join_chunk_texts(
        &split_sources::read_chunks_at(dir.path(), "src/run.rs").expect("fixture reads"),
    );
    let lines: Vec<&str> = concat.lines().collect();
    let wrong = lines[4usize.saturating_sub(9)..4usize.min(lines.len())].join("\n");
    assert!(
        !wrong.contains("file_learning_armed"),
        "concatenated indexing must miss the moved switch, proving the old defect"
    );
}

/// Negative fixtures for the arming verdict: a call without its
/// switch, a second call, and a call outside the pinned function
/// must each fail the verdict.
fn arming_fixture(dir: &tempfile::TempDir, bodies: &[(&str, &str, &str)]) {
    let root = dir.path().join("src/run.rs");
    std::fs::create_dir_all(root.parent().expect("src dir")).expect("src creates");
    let mut root_text = String::new();
    for (name, _, _) in bodies {
        root_text.push_str(&format!("mod {name};\n"));
    }
    root_text.push_str("fn root() {}\n");
    std::fs::write(&root, root_text).expect("root writes");
    for (name, body, header) in bodies {
        let child = dir.path().join(format!("src/run/{name}.rs"));
        std::fs::create_dir_all(child.parent().expect("child dir")).expect("child dir creates");
        std::fs::write(&child, format!("{header}\n{body}")).expect("child writes");
    }
}

const SPLIT_HEADER: &str = "//! split-from: src/run.rs";

#[test]
fn arming_verdict_rejects_a_call_without_its_switch() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[(
            "part",
            "fn capture_with_host() {\n    start_file_learning();\n}\n",
            SPLIT_HEADER,
        )],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

#[test]
fn arming_verdict_rejects_a_second_call() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[
            (
                "part",
                "fn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
                SPLIT_HEADER,
            ),
            (
                "extra",
                "fn capture_with_host() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
                SPLIT_HEADER,
            ),
        ],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

#[test]
fn arming_verdict_rejects_a_call_outside_the_pinned_function() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    arming_fixture(
        &dir,
        &[(
            "part",
            "fn elsewhere() {\n    let armed = file_learning_armed(policy);\n    start_file_learning();\n}\n",
            SPLIT_HEADER,
        )],
    );
    let chunks =
        split_sources::production_chunks_at(dir.path(), "src/run.rs").expect("fixture validates");
    assert!(verify_run_arming_call(&chunks).is_err());
}

/// True when `body` (of `start_file_learning`) gates on the System-only
/// scope check and returns before any arming step. `return` must be the
/// keyword, not part of a longer identifier.
fn gate_returns_before_arm(body: &str) -> bool {
    const GATE: &str = "!matches!(self.scope, Scope::System)";
    const ARM_MARKERS: [&str; 4] = [
        "FileLearner::start",
        "file_learner = Some",
        "learned_rx = Some",
        "mark_partial",
    ];
    let Some(gate) = body.find(GATE) else {
        return false;
    };
    let Some(first_arm) = ARM_MARKERS
        .iter()
        .filter_map(|marker| body.find(marker))
        .min()
    else {
        return false;
    };
    if first_arm < gate {
        return false;
    }
    has_return_keyword(&body[gate..first_arm])
}

fn has_return_keyword(span: &str) -> bool {
    let bytes = span.as_bytes();
    let mut i = 0;
    while i + 6 <= bytes.len() {
        if bytes[i..].starts_with(b"return")
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && bytes.get(i + 6).is_none_or(|next| !is_ident_byte(*next))
        {
            return true;
        }
        i += 1;
    }
    false
}

struct PinOutput {
    sha256: String,
    maps_major: u64,
    maps_minor: u64,
    ino: u64,
}

fn pin_script() -> PathBuf {
    repo_root().join("scripts/mapped-provider-pin.py")
}

fn parse_pin_json(stdout: &[u8]) -> PinOutput {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).expect("the pin script prints one JSON object");
    PinOutput {
        sha256: value["sha256"].as_str().expect("sha256 field").to_string(),
        maps_major: value["mapping"]["dev"][0].as_u64().expect("maps major"),
        maps_minor: value["mapping"]["dev"][1].as_u64().expect("maps minor"),
        ino: value["ino"].as_u64().expect("ino field"),
    }
}

fn run_pin_script(cmd: &mut Command) -> PinOutput {
    let output = cmd.output().expect("python3 runs the pin script");
    assert!(
        output.status.success(),
        "the pin script failed: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    parse_pin_json(&output.stdout)
}

/// Pin through a pathname (the script's ordinary interface).
fn pin_path(path: &Path) -> PinOutput {
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(path);
    run_pin_script(&mut cmd)
}

/// Pin through the held descriptor itself: the child inherits only this
/// fd (its `CLOEXEC` cleared in `pre_exec`) and the script opens it as
/// `/dev/fd/N`, so every byte hashed and every mapping anchored comes
/// from the held file, never from a pathname re-resolution.
fn pin_held_fd(held: &std::fs::File) -> PinOutput {
    let fd = held.as_raw_fd();
    let mut cmd = Command::new("python3");
    cmd.arg("-I").arg(pin_script()).arg(format!("/dev/fd/{fd}"));
    unsafe {
        cmd.pre_exec(move || {
            // SAFETY: runs after `fork`, before `exec`; `fcntl` is
            // async-signal-safe; touches only our own fd.
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    run_pin_script(&mut cmd)
}

/// Held-fd hashing vs path reopen across an ancestor swap. Pins the
/// production rule: hash and privately map the same held fd
/// (`KernelSelfMappingProbe::kernel_maps_key` plus the pin script's rule),
/// never reopen a held object by its pathname. Fixture shape follows the
/// fanotify ancestor-swap twin: the ancestor directory is renamed away
/// and its name is symlinked at a decoy, so the pathname now spells a
/// different live file.
///
/// Negative control (executed below): the swapped pathname pins a
/// different digest, so pointed at `File::open(path)` this guard reports
/// the wrong file and fails.
#[test]
fn held_fd_pin_survives_ancestor_swap() {
    let dir = tempfile::tempdir().expect("fixture tempdir creates");
    let ancestor = dir.path().join("real");
    let decoy = dir.path().join("evil");
    std::fs::create_dir(&ancestor).expect("ancestor creates");
    std::fs::create_dir(&decoy).expect("decoy creates");
    let path = ancestor.join("provider.so");
    let original: Vec<u8> = [&b"held-provider-original-v1\n"[..]; 64].concat();
    let swapped: Vec<u8> = [&b"swapped-provider-evil-v2\n"[..]; 200].concat();
    std::fs::write(&path, &original).expect("original writes");
    std::fs::write(decoy.join("provider.so"), &swapped).expect("decoy writes");
    let expected = std::fs::metadata(&path).expect("original stats");

    // Baseline through the production rule, before the swap. The probe
    // and the script must agree: both read the same held file.
    let baseline = pin_path(&path);
    let held = std::fs::File::open(&path).expect("held fd opens");
    let probe = KernelSelfMappingProbe;
    let mut budget = UnboundedProbeBudget;
    let key = probe
        .kernel_maps_key(&held, &mut budget)
        .expect("the probe maps the held fd");
    assert_eq!(
        (key.device.major, key.device.minor, key.inode),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "probe and script agree on the held file before the swap",
    );

    // The swap: rename the ancestor away, symlink its name at the decoy.
    let moved = dir.path().join("real.moved");
    std::fs::rename(&ancestor, &moved).expect("ancestor renames away");
    std::os::unix::fs::symlink(&decoy, &ancestor).expect("decoy symlinks in");
    let swapped_meta = std::fs::metadata(&path).expect("swapped pathname stats");
    assert_ne!(
        swapped_meta.ino(),
        expected.ino(),
        "the fixture really swapped the pathname onto another file",
    );

    // Held-fd facts still describe the ORIGINAL file.
    let held_pin = pin_held_fd(&held);
    assert_eq!(
        held_pin.sha256, baseline.sha256,
        "held-fd hash is swap-immune",
    );
    assert_eq!(
        (held_pin.maps_major, held_pin.maps_minor, held_pin.ino),
        (baseline.maps_major, baseline.maps_minor, expected.ino()),
        "held-fd maps anchor is swap-immune",
    );
    assert_eq!(
        probe.kernel_maps_key(&held, &mut budget),
        Some(key),
        "held-fd probe key is swap-immune",
    );

    // A path reopen sees the swapped bytes instead.
    let swapped_pin = pin_path(&path);
    assert_ne!(
        swapped_pin.sha256, baseline.sha256,
        "control: the swapped pathname pins different bytes, proving the fixture swaps",
    );
    assert_eq!(
        swapped_pin.ino,
        swapped_meta.ino(),
        "control: the path pin follows the pathname to the decoy",
    );
}

/// Recorded live device pairs `(maps_major, maps_minor, fstat_major,
/// fstat_minor)`, captured 2026-11-14 on host `lu26` (kernel
/// 7.0.0-43-generic) via `scripts/mapped-provider-pin.py`: the `mapping`
/// device is what `/proc/self/maps` renders for a private mapping of the
/// file, the `file_identity` device is its fstat `st_dev` decoded with
/// `os.major`/`os.minor`. Full outputs are filed with the packet evidence
/// (`device-pairs-provenance.log`). Both rows are btrfs (subvolumes `@`
/// and `@home`); no overlay mount was obtainable from this unprivileged
/// lane (user namespaces are AppArmor-restricted, no container access),
/// and the anonymous `0:N` shape below is exactly the overlay/btrfs
/// shape: the maps device is filesystem-level (same `0:35` on both
/// subvolumes) while fstat carries the per-subvolume anonymous device.
const BTRFS_RECORDED: [(u64, u64, u32, u32); 2] = [(0, 35, 0, 37), (0, 35, 0, 47)];

/// Maps identity and fstat identity are separate device domains: on the
/// recorded btrfs pairs the rendered pairs differ, so the kernel word
/// and the fstat word differ too. A domain-mixing comparison (treating
/// one as the other) fails here.
///
/// Pins `Device::to_kdev` (`crates/manifest/src/maps.rs`).
#[test]
fn device_domains_recorded_btrfs_pairs_differ() {
    for (maps_major, maps_minor, fstat_major, fstat_minor) in BTRFS_RECORDED {
        let st_dev = libc::makedev(fstat_major, fstat_minor);
        assert_eq!(
            (libc::major(st_dev), libc::minor(st_dev)),
            (fstat_major, fstat_minor),
            "the recorded userspace decode is faithful",
        );
        let maps = Device {
            major: maps_major,
            minor: maps_minor,
        };
        assert_ne!(
            (maps.major, maps.minor),
            (u64::from(fstat_major), u64::from(fstat_minor)),
            "maps and fstat render different pairs on btrfs",
        );
        assert_ne!(
            maps.to_kdev(),
            st_dev,
            "the kernel word and the fstat word differ across domains",
        );
    }
}

/// Why the btrfs trap is silent: on major-0/minor<256 devices the two
/// layouts agree numerically (see the `Device::from_kdev` docs), so a
/// domain-mixing comparison passes on btrfs-shaped devices and fails
/// everywhere else. Pin the coincidence so the row above is read as
/// structure (different minors), never as layout.
#[test]
fn device_domains_major_zero_layout_coincidence_is_pinned() {
    assert_eq!(
        Device {
            major: 0,
            minor: 35
        }
        .to_kdev(),
        35
    );
    assert_eq!(libc::makedev(0, 35), 35);
}

/// Same-shape control on an identity-filesystem device: the rendered
/// pairs agree (which is why `key_is_identity` may compare them there),
/// but the raw words still differ (kernel word vs userspace word), so a
/// raw-word comparison is wrong even where pairs agree.
#[test]
fn device_domains_ext4_control_agrees_pairs_only() {
    let st_dev = libc::makedev(8, 1);
    assert_eq!((libc::major(st_dev), libc::minor(st_dev)), (8, 1));
    assert_eq!(Device { major: 8, minor: 1 }.to_kdev(), (8 << 20) | 1);
    assert_ne!(
        Device { major: 8, minor: 1 }.to_kdev(),
        st_dev,
        "raw words differ even where the pairs agree",
    );
}

/// [`production_hits`] over inline text, for the matcher self-tests.
fn production_hits_on_text(text: &str, needle: &str) -> Vec<(usize, String, String)> {
    hits_in_file(&scan_text("sample.rs", text), needle)
        .into_iter()
        .map(|hit| (hit.line_no, hit.func, hit.text))
        .collect()
}

#[test]
fn scan_machinery_strips_comments_strings_and_chars() {
    let text = r##"fn prod() -> u64 {
// a `makedev(` mention in a line comment
/// a `makedev(` mention in a doc comment
/* a `makedev(` mention
   in a block comment */
    let open = "a brace { and makedev( in a string";
    let raw = r#"another { and makedev( in a raw string"#;
    let tick: char = '{';
    let wide: char = '界';
    let _ = (tick, wide);
    0x801
}
fn with_lifetime<'a>(x: &'a u64) -> u64 {
    *x
}
"##;
    let stripped = strip_code(text);
    assert!(
        !stripped.contains("makedev("),
        "comments and strings hide nothing:\n{stripped}"
    );
    assert!(
        stripped.contains("let open"),
        "code lines survive:\n{stripped}"
    );
    assert!(
        stripped.contains("with_lifetime"),
        "lifetimes are not chars:\n{stripped}"
    );
    assert!(
        !stripped.contains('界'),
        "multibyte chars are stripped too:\n{stripped}"
    );
    assert_eq!(
        stripped.lines().count(),
        text.lines().count(),
        "line numbers still line up"
    );
    // The braces left are the real ones: both function bodies match.
    let file = scan_text("sample.rs", text);
    let first_open = file.stripped.find('{').expect("first body opens");
    let first_close = match_brace(&file.stripped, first_open).expect("first body closes");
    assert!(
        file.stripped[first_open..=first_close].contains("let open"),
        "string braces never join the depth count"
    );
}

#[test]
fn scan_machinery_ranges_cover_test_items_only() {
    let text = r#"fn prod_bridge() -> u64 {
    libc::makedev(8, 1)
}
#[cfg(test)]
mod tests {
    fn helper() -> u64 {
        libc::makedev(0, 1)
    }
    #[test]
    fn twin() {
        assert_eq!(libc::makedev(0, 1), 1);
    }
}
#[test]
fn loose_twin() {
    let _ = libc::makedev(0, 2);
}
"#;
    assert_eq!(
        production_hits_on_text(text, "makedev(")
            .iter()
            .map(|(line, func, _)| (*line, func.clone()))
            .collect::<Vec<_>>(),
        vec![(2, "prod_bridge".to_string())],
        "only the production site is visible",
    );
    // Negative control: without the `mod tests` wrapper the helper is
    // production code, and the matcher sees it.
    let unwrapped = text.replace("#[cfg(test)]\nmod tests {\n", "").replace(
        "    #[test]\n    fn twin() {\n        assert_eq!(libc::makedev(0, 1), 1);\n    }\n}\n",
        "#[test]\nfn twin() {\n    assert_eq!(libc::makedev(0, 1), 1);\n}\n",
    );
    let funcs: Vec<String> = production_hits_on_text(&unwrapped, "makedev(")
        .iter()
        .map(|(_, func, _)| func.clone())
        .collect();
    assert_eq!(funcs, vec!["prod_bridge".to_string(), "helper".to_string()]);
}

#[test]
fn scan_machinery_finds_enclosing_fn() {
    assert_eq!(
        fn_defined_on("    pub(crate) fn gated() {"),
        Some("gated".to_string())
    );
    assert_eq!(
        fn_defined_on("async unsafe fn mixed() {"),
        Some("mixed".to_string())
    );
    assert_eq!(
        fn_defined_on("fn generic<T>(x: T) {"),
        Some("generic".to_string())
    );
    assert_eq!(fn_defined_on("    let callback: fn(u32);"), None);
    assert_eq!(fn_defined_on(&strip_code("    // fn commented() {")), None);
    let file = scan_text(
        "sample.rs",
        "fn outer() {\n    let x = 1;\n    fn inner() {\n        let y = 2;\n    }\n}\n",
    );
    // The sample has no comments, so stripped lines equal the originals.
    assert_eq!(enclosing_fn(&file, 1), Some("outer".to_string()));
    assert_eq!(enclosing_fn(&file, 3), Some("inner".to_string()));
    assert_eq!(enclosing_fn(&file, 5), Some("outer".to_string()));
}

#[test]
fn arming_gate_predicate_fires_only_on_gated_bodies() {
    let gated = "fn start_file_learning(&mut self) {\n    if !matches!(self.scope, Scope::System) {\n        return;\n    }\n    \
         match FileLearner::start() {\n        Ok((learner, rx)) => {\n            self.file_learner = Some(learner);\n        }\n    }\n}\n";
    assert!(gate_returns_before_arm(gated), "the gated shape passes");
    // Negative controls: no gate, a gate after the arming step, and a
    // `return` that is only part of an identifier.
    let ungated = gated.replace(
        "    if !matches!(self.scope, Scope::System) {\n        return;\n    }\n",
        "",
    );
    assert_ne!(ungated, gated, "the control really removes the gate");
    assert!(!gate_returns_before_arm(&ungated), "a gate-less body fails");
    let late_gate = "fn start_file_learning(&mut self) {\n    self.file_learner = Some(learner);\n    \
         if !matches!(self.scope, Scope::System) {\n        return;\n    }\n}\n";
    assert!(!gate_returns_before_arm(late_gate), "a late gate fails");
    let fake_return = "fn start_file_learning(&mut self) {\n    if !matches!(self.scope, Scope::System) {\n        self.return_probe_flag = true;\n    }\n    \
         self.file_learner = Some(learner);\n}\n";
    assert!(
        !gate_returns_before_arm(fake_return),
        "a `return` inside an identifier is not a return"
    );
}
