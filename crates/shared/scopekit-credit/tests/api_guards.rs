//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Structural guards: properties that must hold by construction and
//! cannot be pinned by behavior alone (absence of `Clone`, manual
//! bounded `Debug`). Each guard fails if the forbidden shape returns,
//! so it kills the corresponding mutant (see MUTATION.md).

use std::path::PathBuf;

fn src_file(name: &str) -> String {
    // Runtime (not compile-time) manifest dir: remote-built test
    // binaries run here with `CARGO_MANIFEST_DIR` set to this package.
    let path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("src")
        .join(name);
    std::fs::read_to_string(&path).expect("crate source present")
}

/// Derive tokens on `#[derive(...)]` lines only (doc comments often name
/// the forbidden traits while forbidding them).
fn derives_in(window: &[&str]) -> String {
    window
        .iter()
        .filter(|line| line.trim_start().starts_with("#[derive"))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// Source lines above the struct declaration (`struct Metered<` etc.).
fn window_above<'a>(lines: &'a [&'a str], number: usize) -> &'a [&'a str] {
    &lines[number.saturating_sub(6)..number]
}

/// Crate root (the package dir) for file-enumerating guards.
fn crate_root() -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap())
}

/// The committed oracle capture agrees with the committed corpora: runs
/// the real merge script in `--check` mode so the corpus cannot drift
/// silently from its oracle. Building this workspace already requires
/// `python3` (dependency preparation), so the test requires it too.
#[test]
fn oracle_merge_check_is_clean() {
    let root = crate_root();
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            root.join("scripts/merge_oracle.py").to_str().unwrap(),
            "--check",
            root.join("tests/corpus/oracle.txt").to_str().unwrap(),
        ])
        .output()
        .expect("python3 runs the merge script");
    assert!(
        output.status.success(),
        "merge --check failed:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

/// Every in-scope file (tracked `.rs`/`.py`/`.md`, mirroring the
/// artifact license contract's scope for this crate) carries its exact
/// SPDX header line. This is the negative control for the license
/// class: break any header and this test names the file.
#[test]
fn spdx_headers_cover_every_crate_source_file() {
    fn walk(dir: &PathBuf, out: &mut Vec<PathBuf>) {
        let entries = std::fs::read_dir(dir).expect("crate dir readable");
        for entry in entries {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                // `target/` never lives here, but never scan build output.
                if path.file_name().is_some_and(|name| name != "target") {
                    walk(&path, out);
                }
            } else {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(&crate_root(), &mut files);
    let mut checked = 0;
    for path in &files {
        let name = path.to_string_lossy().into_owned();
        let expected = if name.ends_with(".rs") {
            Some("//! SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".py") {
            Some("# SPDX-License-Identifier: GPL-3.0-or-later")
        } else if name.ends_with(".md") {
            Some("<!-- SPDX-License-Identifier: GPL-3.0-or-later -->")
        } else {
            None
        };
        let Some(expected) = expected else { continue };
        checked += 1;
        let text = std::fs::read_to_string(path).expect("source readable");
        let mut lines = text.lines();
        let mut first = lines.next().unwrap_or("");
        if name.ends_with(".py") && first.starts_with("#!") {
            first = lines.next().unwrap_or("");
        }
        assert_eq!(
            first,
            expected,
            "{} must start with exactly `{expected}`",
            path.display()
        );
    }
    assert!(
        checked >= 30,
        "guard must cover the whole crate (checked {checked} files)"
    );
}

/// `Metered` must never implement `Clone`: cloning a table copies every
/// entry with no credit. `Clone` appears in `metered.rs` only in trait
/// bounds (`K: Clone` for cursors) and `key.clone()` calls, never in a
/// derive or impl for `Metered` itself.
#[test]
fn metered_has_no_clone() {
    let source = src_file("metered.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Clone"),
                "Metered must not derive Clone (whole-table copy without credit)"
            );
        }
        assert!(
            !code.contains("impl") || !code.contains("Clone for Metered"),
            "metered.rs:{} implements Clone for Metered: {line}",
            number + 1
        );
    }
}

/// `Credit` and `IoPermit` must never implement `Clone` (or `Copy`): an
/// allowance or a paid permit cannot be duplicated; the only deliberate
/// copy is `Credit::snapshot`.
#[test]
fn credit_and_permit_have_no_clone_or_copy() {
    let source = src_file("credit.rs");
    let lines: Vec<&str> = source.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if line.contains("struct Credit<") || line.contains("struct IoPermit<") {
            let derives = derives_in(window_above(&lines, number));
            assert!(
                !derives.contains("Clone") && !derives.contains("Copy"),
                "Credit/IoPermit must not derive Clone/Copy (duplicated allowance)"
            );
        }
        assert!(
            !code.contains("Clone for Credit")
                && !code.contains("Clone for IoPermit")
                && !code.contains("Copy for Credit")
                && !code.contains("Copy for IoPermit"),
            "credit.rs:{} implements Clone/Copy: {line}",
            number + 1
        );
    }
}

/// `Metered` and `Credit` debug through manual bounded impls, never a
/// derived entry dump.
#[test]
fn debug_is_manual_and_bounded() {
    let metered = src_file("metered.rs");
    assert!(
        metered.contains("impl<C: Table> std::fmt::Debug for Metered<C>"),
        "Metered keeps its manual bounded Debug"
    );
    let lines: Vec<&str> = metered.lines().collect();
    for (number, line) in lines.iter().enumerate() {
        if line.contains("struct Metered<") {
            assert!(
                !derives_in(window_above(&lines, number)).contains("Debug"),
                "Metered must not derive Debug (entries would print for free)"
            );
        }
    }
    let credit = src_file("credit.rs");
    assert!(
        credit.contains("impl<C: Clock> std::fmt::Debug for Credit<C>"),
        "Credit keeps its manual Debug"
    );
}

/// Every `retain` requires `MemoryOnly` values: drops free in place,
/// so a table holding descriptors must close them through explicit
/// permit-charged loops instead of silently dropping them in a sweep.
#[test]
fn retains_require_memory_only_values() {
    let source = src_file("metered/inner.rs");
    let lines: Vec<&str> = source.lines().collect();
    let mut retains = 0;
    for (number, line) in lines.iter().enumerate() {
        if line.contains("pub fn retain") {
            retains += 1;
            let signature = lines[number..number + 12.min(lines.len() - number)].join("\n");
            assert!(
                signature.contains("MemoryOnly"),
                "metered.rs:{} retain without a MemoryOnly bound drops unchecked values",
                number + 1
            );
        }
    }
    assert_eq!(
        retains, 4,
        "four retains carry the bound (BTree x2, Vec, VecDeque)"
    );
}

/// The site enums are closed lists: `PostDebitSite`, `UnpacedReason`
/// and `DebtSite` name every row, and the count test pins each list's
/// length, so the wave-3 census can only shrink them. Reopening one
/// with `#[non_exhaustive]` would let a row be added without updating
/// the exhaustive matches in the count test.
#[test]
fn site_enums_are_closed() {
    let source = src_file("sites.rs");
    for (number, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        assert!(
            !code.contains("non_exhaustive"),
            "sites.rs:{} reopens a site enum: {line}",
            number + 1
        );
    }
    for name in ["PostDebitSite", "UnpacedReason", "DebtSite"] {
        assert!(
            source.contains(&format!("pub enum {name}")),
            "the {name} site enum is missing"
        );
    }
}

/// The hot credit and stride primitives carry `#[inline]`: they run
/// once per unit of paced work on the observer's main loop. (Constructors
/// run once per credit or cursor, not per unit, so they need none.) The
/// check is the attribute line itself — exactly `#[inline]` on the
/// non-comment line directly above the definition — never a substring of
/// a comment window, so a doc comment mentioning `#[inline]` cannot green
/// a missing attribute.
#[test]
fn hot_primitives_are_inline() {
    let tables: &[(&str, &[&str])] = &[
        (
            "credit.rs",
            &[
                "try_unit",
                "try_units",
                "io",
                "available",
                "within_deadline",
                "spend_after",
                "spent",
                "remaining",
                "deadline",
            ],
        ),
        ("stride.rs", &["unit", "spend_within", "used"]),
    ];
    for &(file, names) in tables {
        let source = src_file(file);
        let lines: Vec<&str> = source.lines().collect();
        for name in names {
            let number = lines
                .iter()
                .position(|line| {
                    let trimmed = line.trim_start();
                    (trimmed.starts_with("pub fn ") || trimmed.starts_with("fn "))
                        && trimmed.contains(&format!("fn {name}("))
                })
                .unwrap_or_else(|| panic!("{file} has no fn {name}"));
            assert!(
                number >= 1,
                "{file} fn {name} has no line above it to hold the attribute"
            );
            assert_eq!(
                lines[number - 1].trim(),
                "#[inline]",
                "{file} fn {name} lost its #[inline] attribute above the definition",
            );
        }
    }
}

/// One lexical token with its line number. Comments, string and char
/// literals never become tokens, so a shape check over these tokens
/// cannot be fooled by prose the way a substring check can.
#[derive(Debug, Clone)]
struct Tok {
    text: String,
    line: usize,
}

/// Lex `source` into tokens. Handles line comments, nested block
/// comments, plain/byte/raw strings and chars-vs-lifetimes; anything
/// else ASCII-alphanumeric glues into words, every other char is its
/// own token. Panic-free on non-ASCII input (UTF-8-aware slicing).
fn tokenize(source: &str) -> Vec<Tok> {
    fn is_raw_open(bytes: &[u8], at: usize) -> bool {
        // `at` is the `r` of a possible raw string.
        let mut j = at + 1;
        while bytes.get(j) == Some(&b'#') {
            j += 1;
        }
        bytes.get(j) == Some(&b'"')
    }
    let bytes = source.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'"' || (c == b'b' && bytes.get(i + 1) == Some(&b'"')) {
            if c == b'b' {
                i += 1;
            }
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
        } else if (c == b'r' || (c == b'b' && bytes.get(i + 1) == Some(&b'r')))
            && is_raw_open(bytes, if c == b'b' { i + 1 } else { i })
        {
            let start = if c == b'b' { i + 1 } else { i };
            let mut hashes = 0usize;
            let mut j = start + 1;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            j += 1; // opening quote
            let closer: Vec<u8> = std::iter::once(b'"')
                .chain(std::iter::repeat_n(b'#', hashes))
                .collect();
            while j < bytes.len() && !bytes[j..].starts_with(&closer) {
                if bytes[j] == b'\n' {
                    line += 1;
                }
                j += 1;
            }
            i = j + closer.len();
        } else if c == b'\'' {
            let escaped = bytes.get(i + 1) == Some(&b'\\');
            let plain = bytes.get(i + 2) == Some(&b'\'');
            if escaped || plain {
                // Char literal: skip to the closing quote.
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
            } else {
                // Lifetime: quote plus word chars.
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(Tok {
                    text: source[start..i].to_string(),
                    line,
                });
            }
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(Tok {
                text: source[start..i].to_string(),
                line,
            });
        } else if c.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
        } else {
            let ch = source[i..].chars().next().expect("char boundary");
            toks.push(Tok {
                text: ch.to_string(),
                line,
            });
            i += ch.len_utf8();
        }
    }
    toks
}

/// Which item owns a function: the classification drives every rule
/// below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ctx {
    Metered,
    Visits,
    Inner,
    Table,
    Other,
    Free,
}

/// Visibility of a function: bare `pub`, a restricted `pub(...)`, or
/// private.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Vis {
    Pub,
    Restricted,
    Priv,
}

/// One function with its body tokens (empty for `;`-terminated
/// declarations).
#[derive(Debug)]
struct Func {
    name: String,
    vis: Vis,
    ctx: Ctx,
    body: Vec<Tok>,
}

/// Index of the `}` balancing the `{` at `open`.
fn match_brace(toks: &[Tok], open: usize) -> usize {
    assert_eq!(toks[open].text, "{", "match_brace needs a brace");
    let mut depth = 0usize;
    for (k, tok) in toks.iter().enumerate().skip(open) {
        if tok.text == "{" {
            depth += 1;
        } else if tok.text == "}" {
            depth -= 1;
            if depth == 0 {
                return k;
            }
        }
    }
    panic!("unbalanced braces from line {}", toks[open].line);
}

/// Visibility of the `fn` at `at`: bare `pub`, a restricted
/// `pub(...)`, or private.
fn vis_of(toks: &[Tok], at: usize) -> Vis {
    if at == 0 {
        return Vis::Priv;
    }
    if toks[at - 1].text == "pub" {
        return Vis::Pub;
    }
    if toks[at - 1].text != ")" {
        return Vis::Priv;
    }
    let mut depth = 0usize;
    let mut k = at - 1;
    loop {
        if toks[k].text == ")" {
            depth += 1;
        } else if toks[k].text == "(" {
            depth -= 1;
            if depth == 0 {
                if k >= 1 && toks[k - 1].text == "pub" {
                    return Vis::Restricted;
                }
                return Vis::Priv;
            }
        }
        if k == 0 {
            return Vis::Priv;
        }
        k -= 1;
    }
}

/// Parse the `fn` at `toks[at]`; returns the first index past the item.
fn parse_fn(toks: &[Tok], at: usize, ctx: Ctx, out: &mut Vec<Func>) -> usize {
    assert_eq!(toks[at].text, "fn", "parse_fn needs fn");
    let vis = vis_of(toks, at);
    let name = toks[at + 1].text.clone();
    // The signature ends at the first { or ; outside parens/brackets
    // (array lengths hold semicolons; signatures hold no braces).
    let mut parens = 0usize;
    let mut squares = 0usize;
    let mut j = at + 2;
    loop {
        match toks[j].text.as_str() {
            "(" => parens += 1,
            ")" => parens -= 1,
            "[" => squares += 1,
            "]" => squares -= 1,
            "{" if parens == 0 && squares == 0 => {
                let end = match_brace(toks, j);
                out.push(Func {
                    name,
                    vis,
                    ctx,
                    body: toks[j + 1..end].to_vec(),
                });
                return end + 1;
            }
            ";" if parens == 0 && squares == 0 => {
                out.push(Func {
                    name,
                    vis,
                    ctx,
                    body: Vec::new(),
                });
                return j + 1;
            }
            _ => {}
        }
        j += 1;
    }
}

fn classify_impl(header: &[Tok]) -> Ctx {
    let words: Vec<&str> = header.iter().map(|t| t.text.as_str()).collect();
    if words.contains(&"Metered") {
        Ctx::Metered
    } else if words.contains(&"Visits") {
        Ctx::Visits
    } else if words.contains(&"Inner") {
        Ctx::Inner
    } else if words.contains(&"Table") {
        Ctx::Table
    } else {
        Ctx::Other
    }
}

/// Collect every function outside the tests module with its owning
/// context. `mod tests` is skipped whole (balanced braces).
fn collect_funcs(toks: &[Tok]) -> Vec<Func> {
    fn fns_in(slice: &[Tok], ctx: Ctx, out: &mut Vec<Func>) {
        let mut k = 0usize;
        let mut depth = 1usize;
        while k < slice.len() {
            if slice[k].text == "{" {
                depth += 1;
            } else if slice[k].text == "}" {
                depth -= 1;
            } else if slice[k].text == "fn" && depth == 1 {
                // parse_fn returns an index into `slice`; continue there.
                k = parse_fn(slice, k, ctx, out);
                continue;
            }
            k += 1;
        }
    }
    let mut funcs = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        if toks[i].text == "impl" || toks[i].text == "trait" {
            let is_impl = toks[i].text == "impl";
            let mut j = i + 1;
            while toks[j].text != "{" {
                j += 1;
            }
            let ctx = if is_impl {
                classify_impl(&toks[i + 1..j])
            } else {
                Ctx::Other
            };
            let end = match_brace(toks, j);
            fns_in(&toks[j + 1..end], ctx, &mut funcs);
            i = end + 1;
        } else if toks[i].text == "mod" && toks.get(i + 1).is_some_and(|t| t.text == "tests") {
            let mut j = i + 2;
            while toks[j].text != "{" {
                j += 1;
            }
            i = match_brace(toks, j) + 1;
        } else if toks[i].text == "fn" {
            i = parse_fn(toks, i, Ctx::Free, &mut funcs);
        } else {
            i += 1;
        }
    }
    funcs
}

/// The trusted core stays choked: the visit hook fires exactly once,
/// in `Visits::one`, and the core's exact function set is pinned, so
/// growth is a deliberate reviewed edit. Unmetered iteration itself is
/// closed by construction (see the compile-fail proofs on `Table` and
/// `Metered`), not by this guard: no spelling denylist is kept, since
/// any denylist trails the language.
#[test]
fn paid_visits_are_choked_in_the_trusted_core() {
    let source = src_file("metered/inner.rs");
    let toks = tokenize(&source);
    let funcs = collect_funcs(&toks);
    assert!(
        !funcs.is_empty(),
        "the structure scan found no functions to guard"
    );

    // One fire, in Visits::one: moves and point operations never fire.
    let mut fires = Vec::new();
    for f in &funcs {
        for w in f.body.windows(4) {
            if w[0].text == "test_hook"
                && w[1].text == ":"
                && w[2].text == ":"
                && w[3].text == "fire"
            {
                fires.push((f.name.clone(), f.ctx, w[0].line));
            }
        }
    }
    assert_eq!(
        fires.len(),
        1,
        "exactly one hook fire must exist (in Visits::one): {fires:?}"
    );
    assert!(
        fires[0].0 == "one" && fires[0].1 == Ctx::Visits,
        "the one fire must sit in Visits::one: {fires:?}"
    );

    // Exact function set of the core: (context, visibility, name).
    // Anything added here reaches raw containers, so it needs review
    // plus behavioral tests before the pin may grow.
    let mut actual: Vec<(Ctx, Vis, String)> = funcs
        .iter()
        .map(|f| (f.ctx, f.vis, f.name.clone()))
        .collect();
    actual.sort();
    #[allow(clippy::too_many_lines)]
    let groups: Vec<(Ctx, Vis, &str, usize)> = vec![
        (Ctx::Metered, Vis::Pub, "new", 1),
        (Ctx::Metered, Vis::Pub, "scan", 1),
        (Ctx::Metered, Vis::Pub, "scan_mut", 1),
        (Ctx::Metered, Vis::Pub, "walk", 1),
        (Ctx::Metered, Vis::Pub, "retain", 4),
        (Ctx::Metered, Vis::Priv, "default", 1),
        (Ctx::Visits, Vis::Priv, "new", 1),
        (Ctx::Visits, Vis::Priv, "one", 1),
        (Ctx::Free, Vis::Priv, "drive", 1),
        (Ctx::Table, Vis::Priv, "len_inner", 6),
        (Ctx::Table, Vis::Priv, "paid_scan", 6),
        (Ctx::Table, Vis::Priv, "paid_scan_mut", 6),
        (Ctx::Inner, Vis::Restricted, "len_inner", 1),
        (Ctx::Inner, Vis::Restricted, "get", 6),
        (Ctx::Inner, Vis::Restricted, "get_mut", 4),
        (Ctx::Inner, Vis::Restricted, "insert", 4),
        (Ctx::Inner, Vis::Restricted, "remove", 4),
        (Ctx::Inner, Vis::Restricted, "entry", 2),
        (Ctx::Inner, Vis::Restricted, "contains_key", 2),
        (Ctx::Inner, Vis::Restricted, "contains", 2),
        (Ctx::Inner, Vis::Restricted, "first", 4),
        (Ctx::Inner, Vis::Restricted, "pop_first", 2),
        (Ctx::Inner, Vis::Restricted, "last", 2),
        (Ctx::Inner, Vis::Restricted, "push", 1),
        (Ctx::Inner, Vis::Restricted, "pop", 1),
        (Ctx::Inner, Vis::Restricted, "push_back", 1),
        (Ctx::Inner, Vis::Restricted, "push_front", 1),
        (Ctx::Inner, Vis::Restricted, "pop_back", 1),
        (Ctx::Inner, Vis::Restricted, "pop_front", 1),
        (Ctx::Inner, Vis::Restricted, "clear", 6),
    ];
    let mut expected: Vec<(Ctx, Vis, String)> = Vec::new();
    for (ctx, vis, name, times) in groups {
        for _ in 0..times {
            expected.push((ctx, vis, name.to_string()));
        }
    }
    expected.sort();
    assert_eq!(
        actual, expected,
        "the trusted core's function set changed; growth needs review",
    );
}

/// The guard's own lexer is pinned: comments (nesting block ones),
/// strings and chars never produce tokens, and `pub(...)` qualifiers
/// read as restricted. A bug here is a false green in the guard above.
#[test]
fn guard_tokenizer_ignores_prose_and_reads_visibility() {
    let tricky = "/* for ( scan_iter( \" /* nested { */ */ // range(\n\
         \"for scan_iter( range( while\" 'x' '\\n' r#\"loop keys(\"#\n\
         pub(crate) fn evil() { for x in y {} }\n\
         pub(super) fn side() {}\n\
         fn quiet() {}\n";
    let toks = tokenize(tricky);
    let words: Vec<&str> = toks.iter().map(|t| t.text.as_str()).collect();
    assert_eq!(
        words.iter().filter(|w| **w == "for").count(),
        1,
        "only the real loop survives: {words:?}"
    );
    for forbidden in ["scan_iter", "range", "while", "loop", "keys"] {
        assert!(
            !words.contains(&forbidden),
            "prose token {forbidden} leaked: {words:?}"
        );
    }
    let at = words.iter().position(|w| *w == "fn").expect("fns");
    assert_eq!(vis_of(&toks, at), Vis::Restricted);
    let funcs = collect_funcs(&toks);
    let vises: Vec<Vis> = funcs.iter().map(|f| f.vis).collect();
    assert_eq!(
        vises,
        vec![Vis::Restricted, Vis::Restricted, Vis::Priv],
        "pub(crate)/pub(super)/private must read distinctly: {funcs:?}"
    );
}

/// Unordered containers offer no `retain`: without an order there is no
/// bounded resume position (CALLERS.md §9.11). The `HashMap`/`HashSet`
/// impl blocks must not grow one.
#[test]
fn hash_tables_have_no_retain() {
    for file in ["metered.rs", "metered/inner.rs"] {
        let source = src_file(file);
        let mut current: &str = "";
        for (number, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("impl<") && code.contains("Metered<") {
                current = if code.contains("HashMap") {
                    "hashmap"
                } else if code.contains("HashSet") {
                    "hashset"
                } else {
                    "other"
                };
            }
            if (current == "hashmap" || current == "hashset")
                && (code.contains("pub fn retain") || code.contains("fn retain"))
            {
                panic!(
                    "{file}:{} adds retain to an unordered table: {line}",
                    number + 1
                );
            }
        }
    }
}
