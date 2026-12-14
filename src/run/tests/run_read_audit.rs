//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Run-closure root-read audit.
/// Home of the two allowed helpers: direct run-root reads are
/// exempt only inside these two functions in this file.
const HELPER_HOME: &str = "src/test_support/split_sources.rs";
const HELPER_FNS: &[&str] = &["assert_absent_in_run", "assert_count_in_run"];

/// Files the walk must find (non-vacuity guard: a broken walker
/// that scans nothing fails here instead of passing green).
const MUST_FIND: &[&str] = &[
    "src/run/tests.rs",
    "src/run/capture_loop_tests.rs",
    "src/run/root_fence_runtime.rs",
    "src/discovery/engine_tests.rs",
    "src/test_support/split_sources.rs",
    "tests/artifact_contracts.rs",
];

/// The run closure root whose whole-text reads this audit governs.
const RUN_ROOT: &str = "src/run.rs";

/// Whole-closure readers that take the root as their single path
/// argument. `production_ordered` is deliberately absent: it is
/// the blessed order-pin reader, not a positional tail.
const WATCHED_SINGLE: &[&str] = &[
    "read",
    "production",
    "read_ordered",
    "read_chunks",
    "production_chunks",
];

/// (file, enclosing fn, reason): legitimate run-root reads that
/// are not concatenated-text tails. Each entry must match at
/// least one call, so stale entries fail instead of lingering.
const ALLOWLIST: &[(&str, &str, &str)] = &[(
    "tests/identity_guards.rs",
    "non_system_scopes_never_arm_file_learning",
    "production_chunks coordinate scan for the file-learning arming call: per-chunk scan, never indexes concatenated text; split-robustness is the pinned property",
)];

pub(super) fn run() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    for dir in ["src", "tests", "crates"] {
        collect_all_rs(&root.join(dir), &mut files);
    }
    for must in MUST_FIND {
        assert!(
            files.iter().any(|file| file == &root.join(must)),
            "read audit finds {must}"
        );
    }
    assert_test_paths_covered(root, &files);
    let mut violations: Vec<String> = Vec::new();
    let mut allowed: Vec<usize> = vec![0; ALLOWLIST.len()];
    for path in &files {
        let rel = path.strip_prefix(root).unwrap_or(path);
        let rel_str = rel.to_str().unwrap_or("");
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|_| panic!("read audit reads {}", rel.display()));
        // The needle names a string literal, so matching runs on raw
        // text (stripping would blank the very literal); the scanner
        // is string- and comment-aware, so a match always starts in
        // code. Whitespace may sit around the parens and args, so
        // wrapped calls match too.
        let stripped = strip_strings_and_comments(&text);
        let bodies = fn_bodies(&stripped);
        let bound = run_root_bindings(&text);
        for (name, abs, open) in watched_calls(&text) {
            let arg = if name == "read_with_root" {
                second_arg_start(&text, open)
            } else {
                Some(skip_gap(text.as_bytes(), open + 1))
            };
            let Some(arg) = arg else {
                continue;
            };
            if !is_run_root_arg(&text, arg, &bound) {
                continue;
            }
            let owner = bodies
                .iter()
                .find(|(_, start, end)| *start <= abs && abs < *end)
                .map(|(name, _, _)| name.as_str())
                .unwrap_or("<top>");
            let in_code = stripped.as_bytes().get(abs) != Some(&b' ');
            if !in_code {
                continue;
            }
            if rel_str == HELPER_HOME && HELPER_FNS.contains(&owner) {
                continue;
            }
            if let Some(slot) = ALLOWLIST
                .iter()
                .position(|(file, func, _)| *file == rel_str && *func == owner)
            {
                allowed[slot] += 1;
                continue;
            }
            violations.push(format!(
                "{}:{}: {owner} holds a direct {name} run read",
                rel.display(),
                line_of(&text, abs)
            ));
        }
    }
    for (index, (file, func, _)) in ALLOWLIST.iter().enumerate() {
        assert!(
            allowed[index] > 0,
            "read audit allowlist entry unused: {file}::{func}"
        );
    }
    assert!(
        violations.is_empty(),
        "concatenated run reads outside the absence/count helpers:\n{}",
        violations.join("\n")
    );
}

/// Every `.rs` file under `dir`, recursively. Build output and
/// vendored sources are not lane code and stay out.
fn collect_all_rs(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|_| panic!("read audit lists {}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|_| panic!("read audit reads {}", dir.display()))
            .path();
        if path.is_dir() {
            let skip = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| matches!(name, "target" | ".git" | "third-party"));
            if !skip {
                collect_all_rs(&path, out);
            }
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Every exact `architecture/test-paths.txt` entry present in
/// the tree is covered by the walk: these are the test-only
/// files no name pattern matches (no tests name, no
/// `#[cfg(test)]` marker), so each present one is asserted
/// scanned. Absent entries are another lane's files (lanes never
/// edit this list), and patterns are prospective (some match
/// nothing yet), so only the list shape is asserted non-vacuous.
fn assert_test_paths_covered(root: &std::path::Path, files: &[std::path::PathBuf]) {
    let list = std::fs::read_to_string(root.join("architecture/test-paths.txt"))
        .expect("read audit reads architecture/test-paths.txt");
    let mut patterns = 0usize;
    let mut exact = 0usize;
    for line in list.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('*') {
            patterns += 1;
            continue;
        }
        exact += 1;
        if root.join(line).is_file() {
            assert!(
                files.iter().any(|file| file == &root.join(line)),
                "read audit scans {line}"
            );
        }
    }
    assert!(
        patterns > 0 && exact > 0,
        "read audit parses test-paths.txt"
    );
}

/// Every watched-reader call start in code: `(name, name offset,
/// open-paren offset)`. The scan is string- and comment-aware,
/// so matches inside literals or comments never surface; the
/// name must start at an identifier boundary, and the `(` after
/// it is the right boundary (so `production_chunks_at` never
/// matches `production_chunks`).
fn watched_calls(text: &str) -> Vec<(String, usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut s = 0;
    while s < bytes.len() {
        if let Some(next) = skip_trivia(bytes, s) {
            s = next;
            continue;
        }
        let c = bytes[s];
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = s;
            while s < bytes.len() && (bytes[s].is_ascii_alphanumeric() || bytes[s] == b'_') {
                s += 1;
            }
            let word = &text[start..s];
            if WATCHED_SINGLE.contains(&word) || word == "read_with_root" {
                let open = skip_gap(bytes, s);
                if open < bytes.len() && bytes[open] == b'(' {
                    out.push((word.to_string(), start, open));
                }
            }
            continue;
        }
        s += 1;
    }
    out
}

/// Idents the file binds to the run-root literal through a
/// `const`, `static` or `let` (the alias forms a literal-only
/// match would miss).
fn run_root_bindings(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut s = 0;
    while s < bytes.len() {
        if let Some(next) = skip_trivia(bytes, s) {
            s = next;
            continue;
        }
        let c = bytes[s];
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = s;
            while s < bytes.len() && (bytes[s].is_ascii_alphanumeric() || bytes[s] == b'_') {
                s += 1;
            }
            if matches!(&text[start..s], "const" | "static" | "let")
                && let Some(ident) = binding_target(text, s)
            {
                out.push(ident);
            }
            continue;
        }
        s += 1;
    }
    out
}

/// The bound ident when a `const`/`static`/`let` at `from`
/// initializes to the run-root literal (through an optional type
/// ascription), else `None`.
fn binding_target(text: &str, from: usize) -> Option<String> {
    let bytes = text.as_bytes();
    let s = skip_gap(bytes, from);
    let (word, next) = read_ident(text, s)?;
    let (name, s) = if word == "mut" {
        let s = skip_gap(bytes, next);
        let (name, next) = read_ident(text, s)?;
        (name, next)
    } else {
        (word, next)
    };
    let mut s = skip_gap(bytes, s);
    // Optional `: Type` ascription (bracket-aware: `[u8; 14]`
    // carries a semicolon that must not end the scan).
    if bytes.get(s) == Some(&b':') {
        if bytes.get(s + 1) == Some(&b':') {
            return None;
        }
        s += 1;
        let mut depth = 0usize;
        while s < bytes.len() {
            match bytes[s] {
                b'=' if depth == 0 => break,
                b';' | b'{' | b'}' if depth == 0 => return None,
                b'<' | b'(' | b'[' => depth += 1,
                b'>' | b')' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
            s += 1;
        }
    }
    if bytes.get(s) != Some(&b'=') || bytes.get(s + 1) == Some(&b'=') {
        return None;
    }
    let s = skip_gap(bytes, s + 1);
    let (content, _) = parse_string(text, s)?;
    if content == RUN_ROOT {
        Some(name)
    } else {
        None
    }
}

/// True when the argument at `arg` names the run root: the
/// literal (plain or raw) or a file-local const/static/let
/// alias, followed by the argument end.
fn is_run_root_arg(text: &str, arg: usize, bound: &[String]) -> bool {
    if let Some((content, end)) = parse_string(text, arg) {
        if content != RUN_ROOT {
            return false;
        }
        return matches!(next_sigil(text.as_bytes(), end), Some(b')') | Some(b','));
    }
    if let Some((name, end)) = read_ident(text, arg) {
        if !bound.iter().any(|known| known == &name) {
            return false;
        }
        return matches!(next_sigil(text.as_bytes(), end), Some(b')') | Some(b','));
    }
    false
}

/// Start of the second argument: the first top-level comma past
/// the open paren, string- and comment-aware (a nested first
/// argument such as `Path::new(x)` must not end the scan early).
fn second_arg_start(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut s = open + 1;
    while s < bytes.len() {
        if let Some(next) = skip_trivia(bytes, s) {
            s = next;
            continue;
        }
        match bytes[s] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => return None,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => return Some(skip_gap(bytes, s + 1)),
            _ => {}
        }
        s += 1;
    }
    None
}

/// The identifier at `s`, or `None` when `s` starts none.
fn read_ident(text: &str, s: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    if s >= bytes.len() || !(bytes[s].is_ascii_alphabetic() || bytes[s] == b'_') {
        return None;
    }
    let mut end = s + 1;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    Some((text[s..end].to_string(), end))
}

/// The string literal at `s` (plain or raw) as `(content, end)`,
/// or `None` when `s` starts none. Content is the raw slice:
/// escape-obfuscated spellings never equal the run root.
fn parse_string(text: &str, s: usize) -> Option<(String, usize)> {
    let bytes = text.as_bytes();
    let mut t = s;
    if bytes.get(t) == Some(&b'r') {
        t += 1;
        while bytes.get(t) == Some(&b'#') {
            t += 1;
        }
    }
    if bytes.get(t) != Some(&b'"') {
        return None;
    }
    if t == s {
        let mut end = t + 1;
        while end < bytes.len() {
            if bytes[end] == b'\\' {
                end += 2;
                continue;
            }
            if bytes[end] == b'"' {
                return Some((text[t + 1..end].to_string(), end + 1));
            }
            end += 1;
        }
        return None;
    }
    let raw_hashes = t - (s + 1);
    let mut end = t + 1;
    while end < bytes.len() {
        if bytes[end] == b'"'
            && bytes[end + 1..].starts_with(&vec![b'#'; raw_hashes])
            && bytes.get(end + 1 + raw_hashes) != Some(&b'#')
        {
            return Some((text[t + 1..end].to_string(), end + 1 + raw_hashes));
        }
        end += 1;
    }
    None
}

/// First non-gap byte at or after `from`: whitespace and
/// comments skipped, strings and idents left standing.
fn next_sigil(bytes: &[u8], from: usize) -> Option<u8> {
    bytes.get(skip_gap(bytes, from)).copied()
}

/// Offset past whitespace and comments from `from`. Strings and
/// idents are never trivia: the scan stops before them.
fn skip_gap(bytes: &[u8], mut s: usize) -> usize {
    loop {
        while s < bytes.len() && bytes[s].is_ascii_whitespace() {
            s += 1;
        }
        if s < bytes.len()
            && bytes[s] == b'/'
            && let Some(next) = skip_trivia(bytes, s)
            && next > s
        {
            s = next;
            continue;
        }
        return s;
    }
}

/// Offset just past the comment, string or char literal starting
/// at `s`, or `None` when `s` starts code. Lifetimes are never
/// literals: a quote opens a char only in the exact `'x'` shape.
fn skip_trivia(bytes: &[u8], s: usize) -> Option<usize> {
    if s >= bytes.len() {
        return None;
    }
    let rest = &bytes[s..];
    if rest.starts_with(b"//") {
        let mut t = s;
        while t < bytes.len() && bytes[t] != b'\n' {
            t += 1;
        }
        return Some(t);
    }
    if rest.starts_with(b"/*") {
        let mut depth = 0usize;
        let mut t = s;
        while t + 1 < bytes.len() {
            if bytes[t] == b'/' && bytes[t + 1] == b'*' {
                depth += 1;
                t += 2;
            } else if bytes[t] == b'*' && bytes[t + 1] == b'/' {
                depth -= 1;
                t += 2;
                if depth == 0 {
                    break;
                }
            } else {
                t += 1;
            }
        }
        return Some(t.max(s + 1));
    }
    let mut t = s;
    if bytes[t] == b'b' {
        t += 1;
    }
    let raw = t < bytes.len() && bytes[t] == b'r';
    if raw {
        t += 1;
        while t < bytes.len() && bytes[t] == b'#' {
            t += 1;
        }
    }
    if t < bytes.len() && bytes[t] == b'"' {
        let plain = t == s;
        let byte = t == s + 1 && bytes[s] == b'b';
        if plain || byte || raw {
            if !raw {
                let mut end = t + 1;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end += 2;
                        continue;
                    }
                    if bytes[end] == b'"' {
                        return Some(end + 1);
                    }
                    end += 1;
                }
                return Some(end);
            }
            let hashes = t - s - usize::from(byte) - 1;
            let mut end = t + 1;
            while end < bytes.len() {
                if bytes[end] == b'"' && bytes[end + 1..].starts_with(&vec![b'#'; hashes]) {
                    return Some(end + 1 + hashes);
                }
                end += 1;
            }
            return Some(end);
        }
        return None;
    }
    if raw || t > s {
        return None;
    }
    if bytes[s] == b'\'' && super::is_char_quote(bytes, s) {
        if bytes.get(s + 2) == Some(&b'\'') {
            return Some(s + 3);
        }
        return Some(s + 4);
    }
    None
}

/// `(name, start, end)` for every `fn` in already-stripped `text`
/// (tests and helpers): plain brace balance from the signature's
/// opening brace, since literals and comments are blanked.
fn fn_bodies(text: &str) -> Vec<(String, usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let is_fn = bytes[i..].starts_with(b"fn ")
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
        if !is_fn {
            i += 1;
            continue;
        }
        let mut j = i + 3;
        while j < bytes.len() && bytes[j] != b'{' && bytes[j] != b';' {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'{' {
            i = j + 1;
            continue;
        }
        let name: String = text[i + 3..j]
            .split(['(', '<', ' '])
            .next()
            .unwrap_or("")
            .to_string();
        let mut depth = 0usize;
        let mut s = j;
        let mut end = 0usize;
        while s < bytes.len() {
            match bytes[s] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = s + 1;
                        break;
                    }
                }
                _ => {}
            }
            s += 1;
        }
        if end > 0 && !name.is_empty() {
            out.push((name, i, end));
        }
        i = j + 1;
    }
    out
}

/// `text` with string literals (plain, raw and byte), char
/// literals and comments blanked (offsets and newlines preserved).
/// Lifetimes are never literals: a quote opens a char literal
/// only in the exact `'x'`/`'\..'` shapes.
fn strip_strings_and_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, s: usize| {
        if bytes[s] != b'\n' {
            out[s] = b' ';
        }
    };
    let mut s = 0;
    while s < bytes.len() {
        // Raw or byte strings: `r"..."`, `r#"..."#`, `b"..."`, `br"..."`.
        let mut t = s;
        if bytes[t] == b'b' {
            t += 1;
        }
        if t < bytes.len() && bytes[t] == b'r' {
            let mut h = t + 1;
            while h < bytes.len() && bytes[h] == b'#' {
                h += 1;
            }
            if h < bytes.len() && bytes[h] == b'"' {
                let hashes = h - t - 1;
                for k in s..=h {
                    blank(&mut out, k);
                }
                s = h + 1;
                while s < bytes.len() {
                    if bytes[s] == b'"' && bytes[s + 1..].starts_with(&vec![b'#'; hashes]) {
                        for k in s..s + 1 + hashes {
                            blank(&mut out, k);
                        }
                        s += 1 + hashes;
                        break;
                    }
                    blank(&mut out, s);
                    s += 1;
                }
                continue;
            }
        }
        match bytes[s] {
            b'"' => {
                blank(&mut out, s);
                s += 1;
                while s < bytes.len() && bytes[s] != b'"' {
                    if bytes[s] == b'\\' {
                        blank(&mut out, s);
                        s += 1;
                    }
                    blank(&mut out, s);
                    s += 1;
                }
                if s < bytes.len() {
                    blank(&mut out, s);
                    s += 1;
                }
            }
            b'\'' if is_char_literal(bytes, s) => {
                blank(&mut out, s);
                s += 1;
                while s < bytes.len() && bytes[s] != b'\'' {
                    if bytes[s] == b'\\' {
                        blank(&mut out, s);
                        s += 1;
                    }
                    blank(&mut out, s);
                    s += 1;
                }
                if s < bytes.len() {
                    blank(&mut out, s);
                    s += 1;
                }
            }
            b'/' if bytes.get(s + 1) == Some(&b'/') => {
                while s < bytes.len() && bytes[s] != b'\n' {
                    blank(&mut out, s);
                    s += 1;
                }
            }
            b'/' if bytes.get(s + 1) == Some(&b'*') => {
                blank(&mut out, s);
                blank(&mut out, s + 1);
                s += 2;
                while s + 1 < bytes.len() && !(bytes[s] == b'*' && bytes[s + 1] == b'/') {
                    blank(&mut out, s);
                    s += 1;
                }
                if s + 1 < bytes.len() {
                    blank(&mut out, s);
                    blank(&mut out, s + 1);
                    s += 2;
                }
            }
            _ => {
                s += 1;
            }
        }
    }
    String::from_utf8(out).expect("blanking preserves UTF-8")
}

/// True when the quote at `s` opens a char literal (`'x'` or an
/// escape): lifetimes (`'a`, `'static`) never qualify.
fn is_char_literal(bytes: &[u8], s: usize) -> bool {
    if bytes.get(s + 2) == Some(&b'\'') {
        return true;
    }
    bytes.get(s + 1) == Some(&b'\\') && bytes.get(s + 3) == Some(&b'\'')
}

/// 1-based line number of `offset` in `text`.
fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())]
        .chars()
        .filter(|c| *c == '\n')
        .count()
        + 1
}
